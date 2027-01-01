//! Safe retention and cleanup for archive content.
//!
//! The destructive half of this problem has existed for a long time and its
//! safeguard has not. [`storage_backend::BlobBackend::delete`] removes a payload
//! unconditionally, `ReplicaState::{DeletePending, Deleted}` exist, and
//! `storage_migration` walks a *superseded* copy through them once a verified
//! replacement stands (#12, #54). Nothing decided the other direction: removing
//! archive **content** — a mistaken delete, an expired retention window, a cleanup
//! pass — under a policy check that leaves the archive recoverable, and under a
//! record of what that check allowed. `docs/product/PRD.md` names accidental deletion
//! as one of four things the archive must survive, and the accepted threat model
//! states the goal as "avoid single-copy destructive operations".
//!
//! # Two stages, because a deletion is only reversible before it happens
//!
//! [`Janitor::release`] records the decision and starts the retention window. It
//! destroys nothing: the copies keep the lifecycle state they had, so
//! [`storage_policy`] still counts them and [`Janitor::restore`] is a ledger change
//! rather than a recovery operation. Only [`Janitor::purge`] — which cannot run before
//! the window closes — moves replicas to `Deleted` and asks the backend for the
//! payload.
//!
//! Keeping the window in the ledger instead of in the replica state is deliberate.
//! `storage_core::transition_allowed` has no `DeletePending -> Verified` edge
//! (ADR-0003), because a copy that comes back has to earn its count with a verified
//! read-back through `storage_integrity::commit_repair`. Adding one so a janitor could
//! undo its own work would weaken a rule the human-reviewed lifecycle model owns. This
//! crate never needs it.
//!
//! # What the policy refuses
//!
//! A blob is storage shared by whatever points at it: deleting it takes it from every
//! entry at once. So the janitor will not delete content a catalog entry can still
//! reach, and an entry can still reach it while it is live or while it is released but
//! inside its own restoration window — see [`Refusal::RequiredContent`]. That is what
//! lets a cleanup pass retire content two albums share once neither has a restoration
//! promise left to keep, and stops it while either does.
//!
//! The refusal carries durability numbers rather than a local tally: counted replicas
//! and outstanding deficit come from [`storage_policy::evaluate`] over the blob-scoped
//! snapshot, the same scoping `storage_integrity::apply_gated_scrub` uses
//! (REQ-STO-002). Nothing here can widen a window, drop a pin, or hand the evaluator a
//! softer requirement — [`Janitor::durability`] is read-only — so a retention decision
//! cannot become a silent relaxation of a durability requirement (REQ-STO-006). The
//! whole-snapshot report travels back in [`PurgeReport::policy`] instead of gating,
//! because emptying the archive's only copy of a blob on a site lowers the snapshot's
//! `domain_counts` without making any *remaining* object less durable. That is a
//! consequence an operator should see, not a reason to refuse the cleanup forever.
//!
//! # Durability of the decision itself
//!
//! Every release, every attempted and completed blob removal, and every restore goes
//! through `storage_scheduler::JobJournal`, one journal per deletion request under the
//! ledger directory (REQ-STO-005). A replay repeats a delete it cannot prove finished —
//! a begin record with no completion — and skips one with a completion. Repeating is
//! safe because [`storage_backend::BlobBackend::delete`] succeeds on an absent blob. A
//! `Started` with no release record means the process died before the decision
//! committed: nothing was released, and the request is listed by
//! [`Janitor::interrupted`] rather than applied.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use archive_core::{ObjectEntry, ObjectId};
use storage_backend::{BackendError, BlobBackend};
use storage_core::transition_allowed;
use storage_model::{BlobId, ReplicaId, ReplicaState, StorageSnapshot};
use storage_policy::{PolicyError, PolicyReport, StoragePolicy, evaluate, validate};
use storage_scheduler::{JobEvent, JobJournal, JournalError, JournalRecord};

mod record;

use record::{PurgeRecord, ReleaseRecord, RestoreRecord};

/// Longest accepted deletion-request identifier, mirroring the bound `archive_core`
/// puts on catalog identifiers: a request identifier is chosen outside this crate and
/// becomes a file-name component.
const MAX_REQUEST_ID_LEN: usize = 128;
/// Ledger file prefix. One file per deletion request, because
/// `storage_scheduler`'s transition rules allow a journal exactly one start and one
/// finish, and two requests must not interleave inside them.
const LEDGER_PREFIX: &str = "ukiyo-janitor-";
/// Ledger file suffix, matching the journal's line format.
const LEDGER_SUFFIX: &str = ".log";

/// The identifier of one deletion request, and the name of its journal.
///
/// Accepted bodies are URL- and filename-safe and free of the `:` that separates a
/// journal event id from its step, because one request identifier is used as all three:
/// the ledger file name, the event-id prefix, and the field that ties a journaled record
/// back to the request that owns it. An empty body or one carrying a separator would
/// name a file the replay cannot find, or an event id colliding with another step's, so
/// the deletion could not be proven after a crash. Excluding `.` and `/` also rules out a
/// body that escapes the ledger directory.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RequestId(String);

impl RequestId {
    /// Take an identifier chosen elsewhere (an operator, a request queue).
    pub fn new(body: impl Into<String>) -> Result<Self, RequestIdError> {
        let body = body.into();
        if body.is_empty() {
            return Err(RequestIdError::Empty);
        }
        if body.len() > MAX_REQUEST_ID_LEN {
            return Err(RequestIdError::TooLong(body.len()));
        }
        for character in body.chars() {
            if !(character.is_ascii_alphanumeric() || character == '-' || character == '_') {
                return Err(RequestIdError::BadCharacter(character));
            }
        }
        Ok(Self(body))
    }

    /// The body, without any prefix.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Why a deletion request could not be identified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestIdError {
    /// The body is empty.
    Empty,
    /// The body is longer than [`MAX_REQUEST_ID_LEN`], with its length.
    TooLong(usize),
    /// The body carries a character outside the accepted set.
    BadCharacter(char),
}

impl fmt::Display for RequestIdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("a deletion request id cannot be empty"),
            Self::TooLong(length) => write!(
                formatter,
                "a deletion request id cannot exceed {MAX_REQUEST_ID_LEN} characters, found {length}"
            ),
            Self::BadCharacter(character) => {
                write!(formatter, "deletion request id carries {character:?}")
            }
        }
    }
}

impl std::error::Error for RequestIdError {}

/// Who or what asked for the content to go, recorded with the deletion so an audit
/// reader can see its origin. Deliberately closed rather than free text: a janitor's
/// journal outlives the reason given for it, and #97 forbids unconstrained strings in
/// durable records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DeletionOrigin {
    /// The owner removed the object.
    UserRequest,
    /// A declared retention period ended.
    RetentionExpiry,
    /// A scheduled cleanup pass found the content unreachable.
    CleanupPass,
    /// An operator ordered it directly.
    Operator,
}

impl DeletionOrigin {
    /// The token written to the journal.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UserRequest => "user",
            Self::RetentionExpiry => "retention",
            Self::CleanupPass => "cleanup",
            Self::Operator => "operator",
        }
    }

    /// Read back the token written by [`Self::as_str`].
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "user" => Self::UserRequest,
            "retention" => Self::RetentionExpiry,
            "cleanup" => Self::CleanupPass,
            "operator" => Self::Operator,
            _ => return None,
        })
    }
}

impl fmt::Display for DeletionOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One request to delete the content of one archive object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletionRequest {
    /// Stable identity, so retrying a request cannot start the same deletion twice.
    pub id: RequestId,
    /// The catalog entry whose content is to go.
    pub object: ObjectId,
    /// Why it is being asked for.
    pub origin: DeletionOrigin,
    /// Supplied by the caller: nothing here reads a wall clock behind the caller's back,
    /// so identical inputs give an identical outcome.
    pub requested_at_unix: u64,
}

/// Content an operator has declared must never be deleted.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Pin {
    /// One catalog entry's content, whatever blobs it points at now or later.
    Object(ObjectId),
    /// One blob, whoever points at it.
    Blob(BlobId),
}

impl fmt::Display for Pin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Object(object) => write!(formatter, "object {object}"),
            Self::Blob(blob) => write!(formatter, "blob {}", blob.0),
        }
    }
}

/// How long deleted content stays restorable, and what may never be deleted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPolicy {
    /// How long a released object's content is held before purge, in seconds. This is
    /// the whole of what makes a deletion reversible, so the janitor refuses a policy
    /// that makes it irreversible in advance: cleanup with no window is
    /// `BlobBackend::delete` with extra steps. Immediate removal belongs to migration
    /// (#54), which is gated on a verified replacement rather than on a window.
    pub restoration_window_secs: u64,
    /// Content that may never be deleted. Pinned at either granularity, so an entry can
    /// be held back without naming every blob it points at, and one blob can be held
    /// back across every entry that shares it.
    pub never_delete: BTreeSet<Pin>,
}

impl RetentionPolicy {
    /// A policy with a window and nothing pinned.
    pub fn new(restoration_window_secs: u64) -> Self {
        Self {
            restoration_window_secs,
            never_delete: BTreeSet::new(),
        }
    }

    /// Pin content against every future deletion, for chaining.
    pub fn pinning(mut self, pin: Pin) -> Self {
        self.never_delete.insert(pin);
        self
    }

    /// Refuse an ambiguous policy before any deletion is judged against it.
    pub fn validate(&self) -> Result<(), RetentionError> {
        if self.restoration_window_secs == 0 {
            return Err(RetentionError::ZeroRestorationWindow);
        }
        Ok(())
    }

    /// The pin that blocks deleting `object` and `blobs`, if any. Checked at release
    /// *and* again at purge: a pin added while content waits out its window is an
    /// instruction the janitor has to obey before it destroys anything.
    fn blocking_pin(&self, object: &ObjectId, blobs: &[BlobId]) -> Option<Pin> {
        if self.never_delete.contains(&Pin::Object(object.clone())) {
            return Some(Pin::Object(object.clone()));
        }
        blobs
            .iter()
            .map(|blob| Pin::Blob(blob.clone()))
            .find(|pin| self.never_delete.contains(pin))
    }
}

/// A policy that cannot be honoured as written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetentionError {
    /// A window of zero seconds promises no restore at all.
    ZeroRestorationWindow,
}

impl fmt::Display for RetentionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroRestorationWindow => formatter.write_str(
                "a retention policy must hold deleted content for at least one second or it is not a retention policy",
            ),
        }
    }
}

impl std::error::Error for RetentionError {}

/// The decision that permitted a release, recorded with the release itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Permission {
    /// No catalog entry other than the released one can reach this content, and no pin
    /// covers it.
    Unrequired {
        /// Blobs the release covers.
        blobs: usize,
    },
    /// Some blobs are shared with released entries whose own restoration windows had
    /// already closed, so the sharing had to be resolved rather than refused.
    LapsedSharing {
        /// Blobs the release covers.
        blobs: usize,
        /// How many of them another released entry still named.
        shared: usize,
    },
}

/// Why a deletion was refused, with what the caller needs to act on it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The retention policy pins this object, or one of the blobs it names.
    Pinned {
        /// The object the request named.
        object: ObjectId,
        /// The pin that stopped it.
        pin: Pin,
    },
    /// The catalog holds no such entry, so there is no content to release. Deleting
    /// something the archive does not have is a mistaken identifier, not a no-op.
    UnknownObject(ObjectId),
    /// This request identifier already records another object. Reusing it would write two
    /// objects' deletions into one journal.
    RequestIdMismatch {
        /// The identifier the request carried.
        request: RequestId,
        /// The object that identifier already records.
        known: ObjectId,
    },
    /// This request already ran to a close (its release was restored), so retrying it
    /// would record a release the journal has already withdrawn. A new request id is needed.
    RequestClosed {
        /// The identifier the request carried.
        request: RequestId,
        /// The object it recorded.
        object: ObjectId,
    },
    /// The object is already released and waiting out its window.
    AlreadyReleased {
        /// The object named.
        object: ObjectId,
        /// When its content becomes purgeable.
        restorable_until_unix: u64,
    },
    /// The object's content was already purged, so it cannot be released again.
    AlreadyPurged {
        /// The object named.
        object: ObjectId,
        /// When its content went.
        purged_at_unix: u64,
    },
    /// Nothing is released for this object.
    NotReleased(ObjectId),
    /// Purge was asked for while the content is still restorable in place.
    WindowActive {
        /// The object named.
        object: ObjectId,
        /// When its content becomes purgeable.
        restorable_until_unix: u64,
        /// The instant the pass ran at.
        now_unix: u64,
    },
    /// Restore was asked for after the window closed, so the janitor is no longer the
    /// thing that can bring this content back.
    RestorationLapsed {
        /// The object named.
        object: ObjectId,
        /// When the promise expired.
        restorable_until_unix: u64,
        /// The instant the call was made at.
        now_unix: u64,
    },
    /// Another entry can still reach this blob, so removing it would destroy content the
    /// archive is still answerable for — including its last verified replica. The counts
    /// come from the durability accounting, not from a local tally.
    RequiredContent {
        /// The blob that cannot go.
        blob: BlobId,
        /// The entry that keeps it required.
        required_by: ObjectId,
        /// Until when that entry's claim lasts: its own window's close, or `None` for an
        /// entry the janitor has never released.
        protected_until: Option<u64>,
        /// Its counted replicas of this blob right now (REQ-STO-002).
        counted_replicas: usize,
        /// How many more the durability policy still asks of it (REQ-STO-006).
        replica_deficit: usize,
    },
    /// A copy of this content sits in a lifecycle state the shared model will not carry
    /// to `Deleted`. The janitor does not invent an edge (#54): a replica still being
    /// written is finished or aborted by the job that planned it.
    IllegalTransition {
        /// The copy that blocked the purge.
        replica: ReplicaId,
        /// The state it is in.
        from: ReplicaState,
        /// The state the janitor needed next.
        to: ReplicaState,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pinned { object, pin } => {
                write!(formatter, "{object} is not deletable: {pin} is pinned")
            }
            Self::UnknownObject(object) => write!(formatter, "{object} is not in the catalog"),
            Self::RequestIdMismatch { request, known } => write!(
                formatter,
                "deletion request {request} already records {known}, not another object"
            ),
            Self::RequestClosed { request, object } => write!(
                formatter,
                "deletion request {request} for {object} already ran to a close; use a new request id"
            ),
            Self::AlreadyReleased {
                object,
                restorable_until_unix,
            } => write!(
                formatter,
                "{object} is already released and restorable until {restorable_until_unix}"
            ),
            Self::AlreadyPurged {
                object,
                purged_at_unix,
            } => write!(
                formatter,
                "{object}'s content was purged at {purged_at_unix}"
            ),
            Self::NotReleased(object) => write!(formatter, "{object} has not been released"),
            Self::WindowActive {
                object,
                restorable_until_unix,
                now_unix,
            } => write!(
                formatter,
                "{object} is restorable until {restorable_until_unix}, purge asked for at {now_unix}"
            ),
            Self::RestorationLapsed {
                object,
                restorable_until_unix,
                now_unix,
            } => write!(
                formatter,
                "{object} passed its restoration window at {restorable_until_unix}, restore asked for at {now_unix}"
            ),
            Self::RequiredContent {
                blob,
                required_by,
                protected_until,
                counted_replicas,
                replica_deficit,
            } => {
                let until = match protected_until {
                    Some(instant) => instant.to_string(),
                    None => "always".to_string(),
                };
                write!(
                    formatter,
                    "blob {} is reachable from {required_by} with {counted_replicas} counted replicas and a deficit of {replica_deficit}, protected until {until}",
                    blob.0
                )
            }
            Self::IllegalTransition { replica, from, to } => {
                write!(
                    formatter,
                    "replica {} cannot reach {to:?} from {from:?}",
                    replica.0
                )
            }
        }
    }
}

/// A fault in the ledger's own records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LedgerError {
    /// A journal payload this version cannot read, or a record that names content or a
    /// step its own release never covered. Reconstructing a deletion from a
    /// half-understood record would destroy the wrong content, so the whole open fails.
    UnknownRecord {
        /// The event whose payload could not be read.
        event_id: String,
        /// The payload, as stored.
        name: String,
    },
    /// A record names a request other than the one its file belongs to.
    MismatchedRequest {
        /// The journal's own request identifier.
        ledger: RequestId,
        /// The identifier the record carries.
        found: RequestId,
    },
    /// The ledger directory could not be created or read. Cleanup cannot run without
    /// somewhere to record what it deleted.
    Unreadable {
        /// What was being read.
        path: String,
        /// The operating system's reason.
        detail: String,
    },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownRecord { event_id, name } => {
                write!(
                    formatter,
                    "journal record {event_id} is unreadable: {name:?}"
                )
            }
            Self::MismatchedRequest { ledger, found } => {
                write!(
                    formatter,
                    "journal {ledger} holds a record for request {found}"
                )
            }
            Self::Unreadable { path, detail } => {
                write!(formatter, "cannot read cleanup ledger {path}: {detail}")
            }
        }
    }
}

impl std::error::Error for LedgerError {}

/// Why a cleanup operation did not happen.
#[derive(Debug)]
pub enum CleanupError {
    /// The policy refused it. Every refusal names its reason and its numbers.
    Refused(Refusal),
    /// The durability policy given to the janitor is not valid, so nothing can be judged
    /// against it.
    Durability(PolicyError),
    /// The retention policy cannot be honoured as written.
    Retention(RetentionError),
    /// The job journal rejected an append, or could not be opened.
    Journal(JournalError),
    /// The backend could not remove a payload. The release stands and the purge can be
    /// retried: a failed delete leaves the work owed rather than abandoned, so nothing is
    /// recorded as finished that is not proven.
    Backend(BackendError),
    /// A ledger record could not be read.
    Ledger(LedgerError),
}

impl CleanupError {
    /// The refusal behind this failure, when the cause was a policy decision rather than
    /// an I/O fault. [`CleanupError`] carries a journal error, which holds an
    /// `io::Error` and cannot itself be compared, so this is how a caller checks *why* a
    /// cleanup was refused.
    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Refused(refusal) => Some(refusal),
            _ => None,
        }
    }
}

impl fmt::Display for CleanupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(formatter, "refused: {refusal}"),
            Self::Durability(error) => write!(formatter, "durability policy: {error:?}"),
            Self::Retention(error) => write!(formatter, "retention policy: {error}"),
            Self::Journal(error) => write!(formatter, "job journal: {error:?}"),
            Self::Backend(error) => write!(formatter, "backend: {error}"),
            Self::Ledger(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for CleanupError {}

impl From<JournalError> for CleanupError {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

impl From<BackendError> for CleanupError {
    fn from(error: BackendError) -> Self {
        Self::Backend(error)
    }
}

impl From<LedgerError> for CleanupError {
    fn from(error: LedgerError) -> Self {
        Self::Ledger(error)
    }
}

impl From<Refusal> for CleanupError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

/// A release the janitor has recorded, with whatever it has since purged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Release {
    /// The request that produced it.
    pub request: RequestId,
    /// The object whose content is released.
    pub object: ObjectId,
    /// Why the content was asked to go.
    pub origin: DeletionOrigin,
    /// When the release was recorded.
    pub requested_at_unix: u64,
    /// Until when the content stays restorable in place.
    pub restorable_until_unix: u64,
    /// The decision that permitted it, recorded alongside the deletion.
    pub permission: Permission,
    /// The blobs this release covers, in catalog order. This is the deletion's scope: a
    /// replay purges exactly this list, whatever the entry points at by then.
    pub blobs: Vec<BlobId>,
    purged: Vec<BlobId>,
}

impl Release {
    /// The blobs already proven gone.
    pub fn purged_blobs(&self) -> &[BlobId] {
        &self.purged
    }

    /// Whether every blob in scope has been purged.
    pub fn is_complete(&self) -> bool {
        !self.blobs.is_empty() && self.purged.len() == self.blobs.len()
    }

    /// Whether the content can still be restored in place at `now_unix`: inside its
    /// window and with nothing purged yet. A purge only runs once the window has closed,
    /// so for one object these cannot both fail; the check names which half the promise
    /// depends on.
    pub fn is_restorable(&self, now_unix: u64) -> bool {
        now_unix < self.restorable_until_unix && self.purged.is_empty()
    }
}

/// What a completed purge removed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PurgeSummary {
    /// The request that drove it.
    pub request: RequestId,
    /// The object that went.
    pub object: ObjectId,
    /// When the last blob was proven gone.
    pub purged_at_unix: u64,
    /// Every blob removed, in the order the release listed them.
    pub blobs: Vec<BlobId>,
    /// Copies retired from the snapshot.
    pub replicas_retired: usize,
    /// Bytes the retired copies held, counting a copy once and never counting one that a
    /// migration had already put in `DeletePending`.
    pub bytes_released: u64,
}

/// The result of one purge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PurgeReport {
    /// What went, and how much of it.
    pub summary: PurgeSummary,
    /// The durability report before the first copy was retired.
    pub policy_before: PolicyReport,
    /// The durability report after the last one. A cleanup that removes content lowers the
    /// snapshot's counted total by design; what REQ-STO-006 requires is that this is
    /// visible rather than assumed, and that no *remaining* object lost anything — the
    /// second holds because [`Janitor::purge`] refuses shared content outright.
    pub policy: PolicyReport,
}

/// One restored release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Restored {
    /// The request whose release was withdrawn.
    pub request: RequestId,
    /// The object that came back.
    pub object: ObjectId,
    /// When the restore was recorded.
    pub restored_at_unix: u64,
    /// The window the restore was made inside of.
    pub restorable_until_unix: u64,
    /// Blobs untouched by the release. A restore is only possible inside the window,
    /// while nothing has been purged, so this is always the release's full scope.
    pub intact_blobs: usize,
}

/// What one cleanup pass removed, and what it declined to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CleanupPass {
    /// Objects purged in this pass.
    pub purged: Vec<PurgeReport>,
    /// Objects whose purge was refused by policy, each with its reason. A refusal is an
    /// outcome rather than a fault: one pinned album must not hide the rest of what the
    /// pass found.
    pub refused: Vec<(ObjectId, Refusal)>,
}

/// One blob a purge has to remove, with the copies and bytes it accounts for.
struct Step {
    /// Position in the release's blob list, which names the journal step.
    index: usize,
    blob: BlobId,
    replicas: Vec<ReplicaId>,
    bytes: u64,
}

/// Retention policy, durability requirement, and the ledger of what was deleted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Janitor {
    retention: RetentionPolicy,
    durability: StoragePolicy,
    ledger_dir: PathBuf,
    released: BTreeMap<ObjectId, Release>,
    purged: BTreeMap<ObjectId, PurgeSummary>,
    requests: BTreeMap<RequestId, ObjectId>,
    interrupted: Vec<RequestId>,
}

impl Janitor {
    /// Open the ledger, creating it when absent, and rebuild state from the journals on
    /// disk.
    ///
    /// The journal is the source of truth, so a janitor is reconstructible without any
    /// memory of the process that wrote it. A record that cannot be read fails the open
    /// rather than being skipped: a ledger that quietly forgot one deletion would release
    /// content its operator believes is still pinned or already restored.
    pub fn open(
        retention: RetentionPolicy,
        durability: StoragePolicy,
        ledger_dir: impl AsRef<Path>,
    ) -> Result<Self, CleanupError> {
        retention.validate().map_err(CleanupError::Retention)?;
        validate(&durability).map_err(CleanupError::Durability)?;
        let ledger_dir = ledger_dir.as_ref().to_path_buf();
        fs::create_dir_all(&ledger_dir).map_err(|error| unreadable(&ledger_dir, error))?;
        let mut janitor = Self {
            retention,
            durability,
            ledger_dir,
            released: BTreeMap::new(),
            purged: BTreeMap::new(),
            requests: BTreeMap::new(),
            interrupted: Vec::new(),
        };
        janitor.replay()?;
        Ok(janitor)
    }

    /// The retention policy in force. There is no setter: a window widened or a pin
    /// dropped quietly would undo the guarantee the policy exists to give.
    pub fn retention(&self) -> &RetentionPolicy {
        &self.retention
    }

    /// The durability requirement cleanup is judged against. Read-only for the same
    /// reason — see the module documentation on REQ-STO-006.
    pub fn durability(&self) -> &StoragePolicy {
        &self.durability
    }

    /// Releases still awaiting or covering their window, in object order.
    pub fn pending(&self) -> impl Iterator<Item = &Release> {
        self.released.values()
    }

    /// Releases whose content is past its restoration window and so purgeable now, in
    /// object order.
    pub fn due(&self, now_unix: u64) -> Vec<&Release> {
        self.released
            .values()
            .filter(|release| now_unix >= release.restorable_until_unix)
            .collect()
    }

    /// Completed purges, in object order.
    pub fn purge_log(&self) -> impl Iterator<Item = &PurgeSummary> {
        self.purged.values()
    }

    /// Requests whose journal was started but never recorded a release: the process died
    /// before the decision committed, so no content was released. Reported rather than
    /// dropped, because the request needs re-issuing.
    pub fn interrupted(&self) -> &[RequestId] {
        &self.interrupted
    }

    /// What [`Self::release`] would decide, without writing anything. A pass that wants to
    /// show an operator what it would remove asks this first.
    pub fn assess(
        &self,
        request: &DeletionRequest,
        catalog: &[ObjectEntry],
        snapshot: &StorageSnapshot,
    ) -> Result<Release, CleanupError> {
        if let Some(known) = self
            .requests
            .get(&request.id)
            .filter(|known| *known != &request.object)
        {
            return Err(Refusal::RequestIdMismatch {
                request: request.id.clone(),
                known: known.clone(),
            }
            .into());
        }
        if let Some(existing) = self.released.get(&request.object) {
            if existing.request == request.id {
                // The same request again. Its journal already holds the decision, so this
                // is a retry and must report what was decided then.
                return Ok(existing.clone());
            }
            return Err(Refusal::AlreadyReleased {
                object: request.object.clone(),
                restorable_until_unix: existing.restorable_until_unix,
            }
            .into());
        }
        if let Some(summary) = self.purged.get(&request.object) {
            return Err(Refusal::AlreadyPurged {
                object: request.object.clone(),
                purged_at_unix: summary.purged_at_unix,
            }
            .into());
        }
        if self.requests.contains_key(&request.id) {
            return Err(Refusal::RequestClosed {
                request: request.id.clone(),
                object: request.object.clone(),
            }
            .into());
        }
        let entry = catalog
            .iter()
            .find(|candidate| candidate.id == request.object)
            .ok_or_else(|| CleanupError::from(Refusal::UnknownObject(request.object.clone())))?;
        let blobs = referenced_blobs(entry);
        if let Some(pin) = self.retention.blocking_pin(&request.object, &blobs) {
            return Err(Refusal::Pinned {
                object: request.object.clone(),
                pin,
            }
            .into());
        }
        let permission = self.guard(
            &request.object,
            &blobs,
            catalog,
            snapshot,
            request.requested_at_unix,
        )?;
        Ok(Release {
            request: request.id.clone(),
            object: request.object.clone(),
            origin: request.origin,
            requested_at_unix: request.requested_at_unix,
            restorable_until_unix: request
                .requested_at_unix
                .saturating_add(self.retention.restoration_window_secs),
            permission,
            blobs,
            purged: Vec::new(),
        })
    }

    /// Record a deletion decision and open its restoration window. Nothing is destroyed
    /// here.
    ///
    /// Retrying the same [`DeletionRequest`] is a no-op: the journal refuses an event id
    /// replayed with the same payload, and the ledger reports the original decision instead
    /// of starting a second window.
    pub fn release(
        &mut self,
        request: &DeletionRequest,
        catalog: &[ObjectEntry],
        snapshot: &StorageSnapshot,
    ) -> Result<Release, CleanupError> {
        let release = self.assess(request, catalog, snapshot)?;
        if self.released.contains_key(&release.object) {
            return Ok(release);
        }
        let path = self.ledger_path(&release.request);
        let mut journal = JobJournal::open(&path)?;
        if journal.records().is_empty() {
            journal.append(
                &path,
                format!("{}:started", release.request),
                JobEvent::Started,
            )?;
        }
        journal.append(
            &path,
            format!("{}:release", release.request),
            JobEvent::Checkpoint {
                name: record::encode_release(&ReleaseRecord {
                    request: release.request.clone(),
                    object: release.object.clone(),
                    origin: release.origin,
                    requested_at_unix: release.requested_at_unix,
                    restorable_until_unix: release.restorable_until_unix,
                    permission: release.permission.clone(),
                    blobs: release.blobs.clone(),
                }),
                completed: true,
            },
        )?;
        self.requests
            .insert(release.request.clone(), release.object.clone());
        // A request that had started without deciding is decided now.
        self.interrupted.retain(|id| id != &release.request);
        self.released
            .insert(release.object.clone(), release.clone());
        Ok(release)
    }

    /// Withdraw a release inside its restoration window.
    ///
    /// This returns the content to being live in the only sense the janitor controls: it
    /// was never removed, so there is nothing to reconstruct. The copies keep their states
    /// and their count throughout, which is what the window is buying.
    pub fn restore(&mut self, object: &ObjectId, now_unix: u64) -> Result<Restored, CleanupError> {
        let Some(release) = self.released.get(object).cloned() else {
            if let Some(summary) = self.purged.get(object) {
                return Err(Refusal::AlreadyPurged {
                    object: object.clone(),
                    purged_at_unix: summary.purged_at_unix,
                }
                .into());
            }
            return Err(Refusal::NotReleased(object.clone()).into());
        };
        if now_unix >= release.restorable_until_unix {
            return Err(Refusal::RestorationLapsed {
                object: object.clone(),
                restorable_until_unix: release.restorable_until_unix,
                now_unix,
            }
            .into());
        }
        let path = self.ledger_path(&release.request);
        let mut journal = JobJournal::open(&path)?;
        journal.append(
            &path,
            format!("{}:restore", release.request),
            JobEvent::Checkpoint {
                name: record::encode_restore(&RestoreRecord {
                    request: release.request.clone(),
                    object: object.clone(),
                    restored_at_unix: now_unix,
                    restorable_until_unix: release.restorable_until_unix,
                }),
                completed: true,
            },
        )?;
        journal.append(
            &path,
            format!("{}:finished", release.request),
            JobEvent::Finished,
        )?;
        self.released.remove(object);
        Ok(Restored {
            request: release.request.clone(),
            object: object.clone(),
            restored_at_unix: now_unix,
            restorable_until_unix: release.restorable_until_unix,
            intact_blobs: release.blobs.len(),
        })
    }

    /// Remove one released object's content now that its window has closed.
    ///
    /// Every check runs again against the arguments given, not against what was true at
    /// release time: a pin added since then, or a new entry that deduplicated onto one of
    /// these blobs, has to stop a purge that was permitted an hour earlier. The lifecycle
    /// path for every blob is validated before the first payload is removed, so a refusal
    /// leaves the snapshot exactly as it was.
    pub fn purge<B: BlobBackend + ?Sized>(
        &mut self,
        object: &ObjectId,
        backend: &mut B,
        catalog: &[ObjectEntry],
        snapshot: &mut StorageSnapshot,
        now_unix: u64,
    ) -> Result<PurgeReport, CleanupError> {
        let Some(release) = self.released.get(object).cloned() else {
            return Err(if let Some(summary) = self.purged.get(object) {
                Refusal::AlreadyPurged {
                    object: object.clone(),
                    purged_at_unix: summary.purged_at_unix,
                }
            } else {
                Refusal::NotReleased(object.clone())
            }
            .into());
        };
        if now_unix < release.restorable_until_unix {
            return Err(Refusal::WindowActive {
                object: object.clone(),
                restorable_until_unix: release.restorable_until_unix,
                now_unix,
            }
            .into());
        }
        if let Some(pin) = self.retention.blocking_pin(object, &release.blobs) {
            return Err(Refusal::Pinned {
                object: object.clone(),
                pin,
            }
            .into());
        }
        self.guard(object, &release.blobs, catalog, snapshot, now_unix)?;

        let mut steps = Vec::new();
        for (index, blob) in release
            .blobs
            .iter()
            .enumerate()
            .filter(|(_, blob)| !release.purged.contains(blob))
        {
            let (replicas, bytes) = retirement(snapshot, blob)?;
            steps.push(Step {
                index,
                blob: blob.clone(),
                replicas,
                bytes,
            });
        }

        let policy_before =
            evaluate(&self.durability, snapshot).map_err(CleanupError::Durability)?;
        let path = self.ledger_path(&release.request);
        let mut journal = JobJournal::open(&path)?;
        for step in &steps {
            let name = format!("{}:purge:{}", release.request, step.index);
            // A begin record from an interrupted pass is reused rather than rewritten:
            // the journal refuses an event id replayed with different content, and the
            // attempt genuinely did happen at the instant already recorded.
            let attempted_at_unix = match prior_attempt(&journal, &name, object, &step.blob)? {
                Some(instant) => instant,
                None => {
                    journal.append(
                        &path,
                        format!("{name}:begin"),
                        JobEvent::Checkpoint {
                            name: record::encode_purge(&PurgeRecord {
                                request: release.request.clone(),
                                object: object.clone(),
                                blob: step.blob.clone(),
                                replicas: step.replicas.clone(),
                                bytes: step.bytes,
                                attempted_at_unix: now_unix,
                                purged_at_unix: None,
                            }),
                            completed: false,
                        },
                    )?;
                    now_unix
                }
            };
            backend.delete(&step.blob)?;
            delete_copies(snapshot, &step.replicas);
            journal.append(
                &path,
                name,
                JobEvent::Checkpoint {
                    name: record::encode_purge(&PurgeRecord {
                        request: release.request.clone(),
                        object: object.clone(),
                        blob: step.blob.clone(),
                        replicas: step.replicas.clone(),
                        bytes: step.bytes,
                        attempted_at_unix,
                        purged_at_unix: Some(now_unix),
                    }),
                    completed: true,
                },
            )?;
        }
        journal.append(
            &path,
            format!("{}:finished", release.request),
            JobEvent::Finished,
        )?;

        // Read the summary back from the journal rather than adding up this call, so a
        // resumed pass and an uninterrupted one report the same deletion.
        let Kind::Purged(summary) = replay_ledger(&release.request, journal.records())?.kind else {
            return Err(LedgerError::UnknownRecord {
                event_id: format!("{}:finished", release.request),
                name: "a completed purge did not account for every blob in scope".to_string(),
            }
            .into());
        };
        self.released.remove(object);
        self.purged.insert(object.clone(), summary.clone());
        let policy = evaluate(&self.durability, snapshot).map_err(CleanupError::Durability)?;
        Ok(PurgeReport {
            summary,
            policy_before,
            policy,
        })
    }

    /// Purge everything whose window has closed, in object order.
    ///
    /// A policy refusal is recorded against that object and the pass continues, so one
    /// pinned album does not hide the rest of what the pass found. A journal or backend
    /// fault stops the pass instead: continuing would remove more content before the
    /// record of what was already removed is safe.
    pub fn cleanup_pass<B: BlobBackend + ?Sized>(
        &mut self,
        backend: &mut B,
        catalog: &[ObjectEntry],
        snapshot: &mut StorageSnapshot,
        now_unix: u64,
    ) -> Result<CleanupPass, CleanupError> {
        let due = self
            .due(now_unix)
            .into_iter()
            .map(|release| release.object.clone())
            .collect::<Vec<_>>();
        let mut pass = CleanupPass {
            purged: Vec::new(),
            refused: Vec::new(),
        };
        for object in due {
            match self.purge(&object, backend, catalog, snapshot, now_unix) {
                Ok(report) => pass.purged.push(report),
                Err(error) => match error.refusal() {
                    Some(refusal) => pass.refused.push((object, refusal.clone())),
                    None => return Err(error),
                },
            }
        }
        Ok(pass)
    }

    /// Refuse a purge that would destroy content another entry can still reach.
    ///
    /// `object` is the entry being deleted, so it never protects its own content. Every
    /// other entry protects a blob while it is still answerable for it: a released entry
    /// only until its own window closes, because after that its content is doomed too and
    /// refusing both would leave shared content undeletable forever; a live entry
    /// indefinitely.
    fn guard(
        &self,
        object: &ObjectId,
        blobs: &[BlobId],
        catalog: &[ObjectEntry],
        snapshot: &StorageSnapshot,
        now_unix: u64,
    ) -> Result<Permission, CleanupError> {
        let mut shared = 0usize;
        for blob in blobs {
            let mut protected = None;
            let mut lapsed_sharing = false;
            for entry in catalog.iter().filter(|entry| {
                &entry.id != object
                    && !self.purged.contains_key(&entry.id)
                    && entry.content_refs().any(|reference| reference == blob)
            }) {
                if self
                    .retention
                    .never_delete
                    .contains(&Pin::Object(entry.id.clone()))
                {
                    protected = Some((entry.id.clone(), None));
                    break;
                }
                match self.protection_deadline(&entry.id) {
                    Some(deadline) if deadline > now_unix => {
                        protected = Some((entry.id.clone(), Some(deadline)));
                        break;
                    }
                    Some(_) => lapsed_sharing = true,
                    None => {
                        protected = Some((entry.id.clone(), None));
                        break;
                    }
                }
            }
            if let Some((required_by, protected_until)) = protected {
                let report = evaluate(&self.durability, &blob_snapshot(snapshot, blob))
                    .map_err(CleanupError::Durability)?;
                return Err(Refusal::RequiredContent {
                    blob: blob.clone(),
                    required_by,
                    protected_until,
                    counted_replicas: report.verified_replica_count,
                    replica_deficit: report.replica_deficit,
                }
                .into());
            }
            if lapsed_sharing {
                shared += 1;
            }
        }
        Ok(if shared == 0 {
            Permission::Unrequired { blobs: blobs.len() }
        } else {
            Permission::LapsedSharing {
                blobs: blobs.len(),
                shared,
            }
        })
    }

    /// Until when a catalog entry's claim on its content lasts, or `None` while it lasts
    /// indefinitely.
    fn protection_deadline(&self, entry: &ObjectId) -> Option<u64> {
        self.released
            .get(entry)
            .map(|release| release.restorable_until_unix)
    }

    fn ledger_path(&self, request: &RequestId) -> PathBuf {
        self.ledger_dir
            .join(format!("{LEDGER_PREFIX}{}{LEDGER_SUFFIX}", request))
    }

    /// Rebuild the ledger from every journal in the directory.
    ///
    /// Files are listed in name order and their outcomes replayed in timestamp order, so a
    /// release, a restore, and a later release of the same object rebuild the state a
    /// running janitor would have reached whatever identifiers an operator chose.
    fn replay(&mut self) -> Result<(), CleanupError> {
        let mut paths = Vec::new();
        let read =
            fs::read_dir(&self.ledger_dir).map_err(|error| unreadable(&self.ledger_dir, error))?;
        for entry in read {
            let entry = entry.map_err(|error| unreadable(&self.ledger_dir, error))?;
            let path = entry.path();
            let is_ledger = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with(LEDGER_PREFIX) && name.ends_with(LEDGER_SUFFIX)
                });
            if is_ledger {
                paths.push(path);
            }
        }
        paths.sort();

        let mut outcomes = Vec::new();
        for path in paths {
            let ledger = ledger_request(&path)?;
            let journal = JobJournal::open(&path)?;
            outcomes.push(replay_ledger(&ledger, journal.records())?);
        }
        outcomes.sort_by(|left, right| {
            left.instant
                .cmp(&right.instant)
                .then_with(|| left.request.cmp(&right.request))
        });
        for outcome in outcomes {
            let request = outcome.request.clone();
            self.interrupted.retain(|id| id != &request);
            match outcome.kind {
                Kind::Interrupted => self.interrupted.push(request),
                Kind::Released(mut release) => {
                    release.request = request.clone();
                    self.requests.insert(request, release.object.clone());
                    self.released.insert(release.object.clone(), release);
                }
                Kind::Restored(object) => {
                    self.requests.insert(request, object);
                }
                Kind::Purged(summary) => {
                    self.requests.insert(request, summary.object.clone());
                    self.released.remove(&summary.object);
                    self.purged.insert(summary.object.clone(), summary);
                }
            }
        }
        Ok(())
    }
}

/// The blobs one catalog entry's content is made of, in the order the entry lists them,
/// without repeats.
fn referenced_blobs(entry: &ObjectEntry) -> Vec<BlobId> {
    let mut blobs: Vec<BlobId> = Vec::new();
    for reference in entry.content_refs() {
        if !blobs.iter().any(|seen| seen == reference) {
            blobs.push(reference.clone());
        }
    }
    blobs
}

/// The replicas of one blob, with the full resource inventory kept so eligibility is
/// judged on the same snapshot. Same scoping `storage_integrity` uses for its per-blob
/// check.
fn blob_snapshot(snapshot: &StorageSnapshot, blob: &BlobId) -> StorageSnapshot {
    StorageSnapshot {
        resources: snapshot.resources.clone(),
        replicas: snapshot
            .replicas
            .iter()
            .filter(|copy| &copy.blob == blob)
            .cloned()
            .collect(),
    }
}

/// The copies a purge of `blob` has to retire, and the bytes they hold.
///
/// Each copy must reach `Deleted` along edges the shared lifecycle model allows (#54: the
/// cleanup path and the migration path agree on one sequence), so a copy still being
/// written stops the whole step before any payload is removed. Bytes are counted only for
/// copies that still hold one, so a copy a migration had already put in `DeletePending` is
/// retired without being freed twice.
fn retirement(snapshot: &StorageSnapshot, blob: &BlobId) -> Result<(Vec<ReplicaId>, u64), Refusal> {
    let mut replicas = Vec::new();
    let mut bytes = 0u64;
    for replica in snapshot
        .replicas
        .iter()
        .filter(|copy| &copy.blob == blob && copy.state != ReplicaState::Deleted)
    {
        let mut current = replica.state.clone();
        if current != ReplicaState::DeletePending {
            for next in [ReplicaState::DeletePending, ReplicaState::Deleted] {
                if !transition_allowed(&current, &next) {
                    return Err(Refusal::IllegalTransition {
                        replica: replica.id.clone(),
                        from: current,
                        to: next,
                    });
                }
                current = next;
            }
            bytes = bytes.saturating_add(replica.size_bytes);
        }
        replicas.push(replica.id.clone());
    }
    Ok((replicas, bytes))
}

/// Record the retired copies in the snapshot. Only the state moves: verification,
/// integrity and availability are facts about bytes that were observed, and a deleted copy
/// stops counting through `storage_policy::counts_toward_durability` long before those
/// facts are thrown away.
fn delete_copies(snapshot: &mut StorageSnapshot, replicas: &[ReplicaId]) {
    for replica in snapshot
        .replicas
        .iter_mut()
        .filter(|copy| replicas.contains(&copy.id))
    {
        replica.state = ReplicaState::Deleted;
    }
}

/// The attempt instant a step already recorded, if an interrupted pass left one.
///
/// A begin record naming different content than the step is about to remove is a ledger
/// fault, not a hint: purging on top of it would attach a deletion to the wrong blob.
fn prior_attempt(
    journal: &JobJournal,
    name: &str,
    object: &ObjectId,
    blob: &BlobId,
) -> Result<Option<u64>, CleanupError> {
    let event_id = format!("{name}:begin");
    let Some(record) = journal
        .records()
        .iter()
        .find(|record| record.event_id == event_id)
    else {
        return Ok(None);
    };
    let JobEvent::Checkpoint { name: payload, .. } = &record.event else {
        return Err(LedgerError::UnknownRecord {
            event_id: record.event_id.clone(),
            name: "an attempt marker that is not a checkpoint".to_string(),
        }
        .into());
    };
    let record::Decoded::Purge(stored) = record::decode(&record.event_id, payload)? else {
        return Err(LedgerError::UnknownRecord {
            event_id: record.event_id.clone(),
            name: payload.clone(),
        }
        .into());
    };
    if &stored.object != object || &stored.blob != blob || stored.purged_at_unix.is_some() {
        return Err(LedgerError::UnknownRecord {
            event_id: record.event_id.clone(),
            name: payload.clone(),
        }
        .into());
    }
    Ok(Some(stored.attempted_at_unix))
}

/// The request a ledger file belongs to, read from its name.
fn ledger_request(path: &Path) -> Result<RequestId, CleanupError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            CleanupError::Ledger(LedgerError::Unreadable {
                path: path.display().to_string(),
                detail: "ledger file name is not UTF-8".to_string(),
            })
        })?;
    let body = name
        .strip_prefix(LEDGER_PREFIX)
        .and_then(|rest| rest.strip_suffix(LEDGER_SUFFIX))
        .unwrap_or(name);
    RequestId::new(body).map_err(|error| {
        CleanupError::Ledger(LedgerError::Unreadable {
            path: path.display().to_string(),
            detail: error.to_string(),
        })
    })
}

fn unreadable(path: &Path, error: std::io::Error) -> CleanupError {
    CleanupError::Ledger(LedgerError::Unreadable {
        path: path.display().to_string(),
        detail: error.to_string(),
    })
}

/// What one journal turned out to record.
#[derive(Debug)]
struct Outcome {
    /// The latest instant in the file, used to order a replay across files.
    instant: u64,
    request: RequestId,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    /// Started, but no release was ever recorded.
    Interrupted,
    /// Awaiting purge, wholly or partly. Carries what had already been purged.
    Released(Release),
    /// Withdrawn inside its window.
    Restored(ObjectId),
    /// Every blob in scope is proven gone.
    Purged(PurgeSummary),
}

/// Rebuild one request's state from its journal records.
fn replay_ledger(ledger: &RequestId, records: &[JournalRecord]) -> Result<Outcome, CleanupError> {
    let mut release: Option<Release> = None;
    let mut restored = None;
    let mut instant = 0u64;
    let mut retired = 0usize;
    let mut bytes = 0u64;
    for entry in records {
        let JobEvent::Checkpoint { name, .. } = &entry.event else {
            continue;
        };
        match record::decode(&entry.event_id, name)? {
            record::Decoded::Release(stored) => {
                check_request(ledger, &stored.request)?;
                instant = instant.max(stored.requested_at_unix);
                release = Some(Release {
                    request: stored.request.clone(),
                    object: stored.object.clone(),
                    origin: stored.origin,
                    requested_at_unix: stored.requested_at_unix,
                    restorable_until_unix: stored.restorable_until_unix,
                    permission: stored.permission,
                    blobs: stored.blobs,
                    purged: Vec::new(),
                });
            }
            record::Decoded::Purge(stored) => {
                check_request(ledger, &stored.request)?;
                let Some(release) = release.as_mut() else {
                    return Err(LedgerError::UnknownRecord {
                        event_id: entry.event_id.clone(),
                        name: name.clone(),
                    }
                    .into());
                };
                if release.object != stored.object || !release.blobs.contains(&stored.blob) {
                    // A purge step for content the release never covered would report a
                    // deletion no decision authorised.
                    return Err(LedgerError::UnknownRecord {
                        event_id: entry.event_id.clone(),
                        name: name.clone(),
                    }
                    .into());
                }
                instant = instant.max(stored.attempted_at_unix);
                let Some(purged_at) = stored.purged_at_unix else {
                    // A begin record with no completion: the delete is repeated on the
                    // next pass, so it is not counted here.
                    continue;
                };
                instant = instant.max(purged_at);
                if !release.purged.contains(&stored.blob) {
                    release.purged.push(stored.blob.clone());
                    retired += stored.replicas.len();
                    bytes = bytes.saturating_add(stored.bytes);
                }
            }
            record::Decoded::Restore(stored) => {
                check_request(ledger, &stored.request)?;
                instant = instant.max(stored.restored_at_unix);
                restored = Some(stored.object);
            }
        }
    }

    let Some(release) = release else {
        return Ok(Outcome {
            instant,
            request: ledger.clone(),
            kind: Kind::Interrupted,
        });
    };
    if let Some(object) = restored {
        return Ok(Outcome {
            instant,
            request: ledger.clone(),
            kind: Kind::Restored(object),
        });
    }
    if release.is_complete() {
        return Ok(Outcome {
            instant,
            request: ledger.clone(),
            kind: Kind::Purged(PurgeSummary {
                request: release.request.clone(),
                object: release.object.clone(),
                purged_at_unix: instant,
                blobs: release.blobs.clone(),
                replicas_retired: retired,
                bytes_released: bytes,
            }),
        });
    }
    Ok(Outcome {
        instant,
        request: ledger.clone(),
        kind: Kind::Released(release),
    })
}

fn check_request(ledger: &RequestId, found: &RequestId) -> Result<(), CleanupError> {
    if ledger == found {
        Ok(())
    } else {
        Err(LedgerError::MismatchedRequest {
            ledger: ledger.clone(),
            found: found.clone(),
        }
        .into())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use archive_core::{AlbumId, ObjectEntry, ObjectId};
    use storage_model::{
        AvailabilityStatus, BlobId, FailureDomain, FailureDomainKind, IntegrityStatus, Replica,
        ReplicaId, ReplicaState, ResourceHealth, ResourceId, StorageClass, StorageResource,
        StorageSnapshot, VerificationStatus,
    };
    use storage_scheduler::{JobEvent, JournalRecord};

    use crate::record;
    use crate::record::{PurgeRecord, ReleaseRecord};
    use crate::{
        CleanupError, DeletionOrigin, Janitor, Kind, LedgerError, Permission, Pin, Refusal,
        RequestId, RequestIdError, RetentionError, RetentionPolicy, blob_snapshot,
        referenced_blobs, replay_ledger, retirement,
    };

    static LEDGER_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// A directory of its own per case, so two tests cannot read each other's ledger.
    fn ledger_dir(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = LEDGER_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ukiyo-janitor-{tag}-{nonce}-{sequence}"))
    }

    /// A durability requirement of two counted copies, each in a site.
    fn durability() -> storage_policy::StoragePolicy {
        storage_policy::StoragePolicy {
            minimum_verified_replicas: 2,
            required_domain_kinds: vec![FailureDomainKind::Site],
            allowed_classes: None,
        }
    }

    fn object(body: &str) -> ObjectId {
        ObjectId::new(body).expect("test object id")
    }

    fn entry(body: &str, blobs: &[&str]) -> ObjectEntry {
        ObjectEntry {
            id: object(body),
            album: AlbumId::new("album").expect("test album id"),
            content: BlobId(blobs[0].into()),
            authorized_metadata: blobs
                .iter()
                .skip(1)
                .map(|blob| BlobId((*blob).into()))
                .collect(),
        }
    }

    fn replica(id: &str, blob: &str, resource: &str, state: ReplicaState) -> Replica {
        Replica {
            id: ReplicaId(id.into()),
            blob: BlobId(blob.into()),
            resource: ResourceId(resource.into()),
            state,
            verification: VerificationStatus::Verified,
            integrity: IntegrityStatus::Healthy,
            availability: AvailabilityStatus::Available,
            verified_at_unix: Some(1),
            last_existence_check_unix: Some(1),
            last_read_unix: None,
            last_write_unix: Some(1),
            size_bytes: 4096,
        }
    }

    fn site(value: &str) -> FailureDomain {
        FailureDomain {
            kind: FailureDomainKind::Site,
            value: value.into(),
        }
    }

    fn resource(id: &str, site_value: &str) -> StorageResource {
        StorageResource {
            id: ResourceId(id.into()),
            class: StorageClass::Warm,
            health: ResourceHealth::Online,
            capacity_bytes: Some(100),
            used_bytes: Some(0),
            domains: BTreeSet::from([site(site_value)]),
            capabilities: BTreeSet::new(),
        }
    }

    fn snapshot(replicas: Vec<Replica>) -> StorageSnapshot {
        StorageSnapshot {
            resources: vec![resource("one", "north"), resource("two", "south")],
            replicas,
        }
    }

    #[test]
    fn a_window_of_zero_seconds_is_not_a_retention_policy() {
        assert_eq!(
            RetentionPolicy::new(0).validate(),
            Err(RetentionError::ZeroRestorationWindow)
        );
        let error = Janitor::open(
            RetentionPolicy::new(0),
            durability(),
            ledger_dir("zero-window"),
        )
        .expect_err("opening with a zero-second window must fail");
        assert!(
            matches!(
                error,
                CleanupError::Retention(RetentionError::ZeroRestorationWindow)
            ),
            "{error}"
        );
        assert!(error.to_string().contains("at least one second"), "{error}");
    }

    #[test]
    fn a_request_id_is_safe_as_a_file_name_and_event_prefix() {
        for accepted in ["req-1", "cleanup_2026_12_30", "a1"] {
            assert!(RequestId::new(accepted).is_ok(), "must accept {accepted}");
        }
        for rejected in ["", "../escape", "a/b", "a:b", "a b", &"x".repeat(129)] {
            assert!(
                RequestId::new(rejected).is_err(),
                "must reject {rejected:?}"
            );
        }
        assert_eq!(
            RequestId::new("a/b").err(),
            Some(RequestIdError::BadCharacter('/'))
        );
        assert_eq!(
            RequestId::new("x".repeat(129)).err(),
            Some(RequestIdError::TooLong(129))
        );
    }

    #[test]
    fn origin_tokens_round_trip_and_reject_anything_else() {
        for origin in [
            DeletionOrigin::UserRequest,
            DeletionOrigin::RetentionExpiry,
            DeletionOrigin::CleanupPass,
            DeletionOrigin::Operator,
        ] {
            assert_eq!(DeletionOrigin::parse(origin.as_str()), Some(origin));
        }
        assert_eq!(DeletionOrigin::parse("anything else"), None);
    }

    #[test]
    fn a_purge_step_for_content_the_release_never_covered_is_refused() {
        // A journal whose step names a blob outside its release would let a replay
        // report a deletion no decision authorised, so the record is refused rather
        // than applied.
        let request = RequestId::new("req-1").expect("test request id");
        let started = JournalRecord {
            event_id: "req-1:started".into(),
            sequence: 1,
            event: JobEvent::Started,
        };
        let release = JournalRecord {
            event_id: "req-1:release".into(),
            sequence: 2,
            event: JobEvent::Checkpoint {
                name: record::encode_release(&ReleaseRecord {
                    request: request.clone(),
                    object: object("holiday"),
                    origin: DeletionOrigin::UserRequest,
                    requested_at_unix: 1,
                    restorable_until_unix: 61,
                    permission: Permission::Unrequired { blobs: 1 },
                    blobs: vec![BlobId("holiday.jpg".into())],
                }),
                completed: true,
            },
        };
        let honest = JournalRecord {
            event_id: "req-1:purge:0".into(),
            sequence: 3,
            event: JobEvent::Checkpoint {
                name: record::encode_purge(&PurgeRecord {
                    request: request.clone(),
                    object: object("holiday"),
                    blob: BlobId("holiday.jpg".into()),
                    replicas: vec![ReplicaId("one:holiday.jpg".into())],
                    bytes: 128,
                    attempted_at_unix: 61,
                    purged_at_unix: Some(61),
                }),
                completed: true,
            },
        };
        let records = [started.clone(), release.clone(), honest.clone()];
        let outcome = replay_ledger(&request, &records).expect("a consistent ledger replays");
        let Kind::Purged(summary) = outcome.kind else {
            panic!("a completed purge is a purge");
        };
        assert_eq!(summary.replicas_retired, 1);
        assert_eq!(summary.bytes_released, 128);

        // A step naming a blob the release did not cover.
        let wrong_blob = JournalRecord {
            event_id: "req-1:purge:0".into(),
            sequence: 3,
            event: JobEvent::Checkpoint {
                name: record::encode_purge(&PurgeRecord {
                    blob: BlobId("somewhere-else.jpg".into()),
                    ..purge_record(&request)
                }),
                completed: true,
            },
        };
        // A step naming another object's content.
        let wrong_object = JournalRecord {
            event_id: "req-1:purge:0".into(),
            sequence: 3,
            event: JobEvent::Checkpoint {
                name: record::encode_purge(&PurgeRecord {
                    object: object("elsewhere"),
                    ..purge_record(&request)
                }),
                completed: true,
            },
        };
        for tampered in [wrong_blob, wrong_object] {
            let records = [started.clone(), release.clone(), tampered];
            let error = replay_ledger(&request, &records)
                .expect_err("a step outside its release's scope must fail the replay");
            assert!(
                matches!(
                    error,
                    CleanupError::Ledger(LedgerError::UnknownRecord { .. })
                ),
                "{error}"
            );
        }
    }

    fn purge_record(request: &RequestId) -> PurgeRecord {
        PurgeRecord {
            request: request.clone(),
            object: object("holiday"),
            blob: BlobId("holiday.jpg".into()),
            replicas: vec![ReplicaId("one:holiday.jpg".into())],
            bytes: 128,
            attempted_at_unix: 61,
            purged_at_unix: Some(61),
        }
    }

    #[test]
    fn a_release_record_written_under_another_request_is_not_this_ledgers() {
        let ledger = RequestId::new("req-a").expect("test id");
        let records = vec![JournalRecord {
            event_id: "req-a:release".into(),
            sequence: 1,
            event: JobEvent::Checkpoint {
                name: record::encode_release(&ReleaseRecord {
                    request: RequestId::new("req-b").expect("test id"),
                    object: object("holiday"),
                    origin: DeletionOrigin::UserRequest,
                    requested_at_unix: 1,
                    restorable_until_unix: 61,
                    permission: Permission::Unrequired { blobs: 1 },
                    blobs: vec![BlobId("holiday.jpg".into())],
                }),
                completed: true,
            },
        }];
        let error =
            replay_ledger(&ledger, &records).expect_err("a record cannot claim a different ledger");
        match &error {
            CleanupError::Ledger(LedgerError::MismatchedRequest {
                ledger: named,
                found,
            }) => {
                assert_eq!(named.as_str(), "req-a");
                assert_eq!(found.as_str(), "req-b");
            }
            other => panic!("expected a mismatched-request fault, found {other}"),
        }
    }

    #[test]
    fn a_pinned_blob_blocks_the_object_that_shares_it() {
        let by_blob = RetentionPolicy::new(60).pinning(Pin::Blob(BlobId("shared".into())));
        assert_eq!(
            by_blob.blocking_pin(
                &object("holiday"),
                &[BlobId("other".into()), BlobId("shared".into())]
            ),
            Some(Pin::Blob(BlobId("shared".into())))
        );
        assert_eq!(
            by_blob.blocking_pin(&object("holiday"), &[BlobId("other".into())]),
            None
        );
        let by_object = RetentionPolicy::new(60).pinning(Pin::Object(object("holiday")));
        assert_eq!(
            by_object.blocking_pin(&object("holiday"), &[BlobId("other".into())]),
            Some(Pin::Object(object("holiday")))
        );
    }

    #[test]
    fn catalog_order_lists_each_blob_once() {
        assert_eq!(
            referenced_blobs(&entry("holiday", &["content", "meta", "content"])),
            vec![BlobId("content".into()), BlobId("meta".into())]
        );
    }

    /// The per-blob scoping a refusal reports its numbers from must keep the whole
    /// resource inventory, or resource eligibility would be judged against a snapshot
    /// `storage_policy` was never written for.
    #[test]
    fn a_blob_scoped_snapshot_keeps_every_resource_and_drops_other_blobs() {
        let store = snapshot(vec![
            replica("one:a", "a", "one", ReplicaState::Verified),
            replica("two:a", "a", "two", ReplicaState::Verified),
            replica("one:b", "b", "one", ReplicaState::Verified),
        ]);
        let scoped = blob_snapshot(&store, &BlobId("a".into()));
        assert_eq!(scoped.resources.len(), 2);
        assert_eq!(
            scoped
                .replicas
                .iter()
                .map(|copy| copy.id.0.clone())
                .collect::<Vec<_>>(),
            vec!["one:a".to_string(), "two:a".to_string()]
        );
    }

    #[test]
    fn a_copy_still_being_written_stops_a_purge_before_any_payload_goes() {
        let store = snapshot(vec![
            replica("one:a", "a", "one", ReplicaState::Verified),
            replica("two:a", "a", "two", ReplicaState::Planned),
        ]);
        let error =
            retirement(&store, &BlobId("a".into())).expect_err("a planned copy cannot be retired");
        assert_eq!(
            error,
            Refusal::IllegalTransition {
                replica: ReplicaId("two:a".into()),
                from: ReplicaState::Planned,
                to: ReplicaState::DeletePending,
            }
        );
    }

    /// A copy a migration already put in `DeletePending` still has to be retired, and must
    /// not be counted as freed space a second time.
    #[test]
    fn a_copy_already_awaiting_deletion_is_retired_without_being_counted() {
        let store = snapshot(vec![
            replica("one:a", "a", "one", ReplicaState::Verified),
            replica("two:a", "a", "two", ReplicaState::DeletePending),
        ]);
        let (replicas, bytes) =
            retirement(&store, &BlobId("a".into())).expect("both can be retired");
        assert_eq!(
            replicas,
            vec![ReplicaId("one:a".into()), ReplicaId("two:a".into())]
        );
        assert_eq!(bytes, 4_096);
    }

    #[test]
    fn a_started_journal_with_no_release_records_nothing() {
        let request = RequestId::new("interrupted").expect("test request id");
        let records = vec![JournalRecord {
            event_id: "interrupted:started".into(),
            sequence: 1,
            event: JobEvent::Started,
        }];
        let outcome = replay_ledger(&request, &records).expect("replay");
        assert!(matches!(outcome.kind, Kind::Interrupted));
        assert_eq!(outcome.request, request);
    }

    #[test]
    fn every_refusal_explains_itself_to_a_caller() {
        let cases = [
            Refusal::Pinned {
                object: object("holiday"),
                pin: Pin::Object(object("holiday")),
            }
            .to_string(),
            Refusal::RequiredContent {
                blob: BlobId("shared".into()),
                required_by: object("trip"),
                protected_until: Some(1_700_008_640),
                counted_replicas: 1,
                replica_deficit: 1,
            }
            .to_string(),
            Refusal::UnknownObject(object("gone")).to_string(),
            Refusal::NotReleased(object("gone")).to_string(),
            Refusal::WindowActive {
                object: object("holiday"),
                restorable_until_unix: 60,
                now_unix: 10,
            }
            .to_string(),
            Refusal::RestorationLapsed {
                object: object("holiday"),
                restorable_until_unix: 60,
                now_unix: 61,
            }
            .to_string(),
            Refusal::AlreadyPurged {
                object: object("holiday"),
                purged_at_unix: 61,
            }
            .to_string(),
            Refusal::AlreadyReleased {
                object: object("holiday"),
                restorable_until_unix: 61,
            }
            .to_string(),
            Refusal::RequestIdMismatch {
                request: RequestId::new("req").expect("test id"),
                known: object("holiday"),
            }
            .to_string(),
            Refusal::IllegalTransition {
                replica: ReplicaId("one:a".into()),
                from: ReplicaState::Planned,
                to: ReplicaState::DeletePending,
            }
            .to_string(),
        ];
        for text in &cases {
            assert!(!text.is_empty(), "a refusal must never be silent");
        }
        assert!(
            cases[1].contains("deficit of 1")
                && cases[1].contains("1_700_008_640".replace('_', "").as_str()),
            "{}",
            cases[1]
        );
        assert!(cases[4].contains("restorable until 60"), "{}", cases[4]);
    }

    #[test]
    fn the_two_permissions_state_what_was_resolved() {
        assert_eq!(
            Permission::Unrequired { blobs: 3 },
            Permission::Unrequired { blobs: 3 }
        );
        assert_ne!(
            Permission::LapsedSharing {
                blobs: 3,
                shared: 1
            },
            Permission::Unrequired { blobs: 3 }
        );
    }

    #[test]
    fn a_ledger_fault_names_the_record_it_could_not_read() {
        let error = LedgerError::UnknownRecord {
            event_id: "req-1:purge:0".into(),
            name: "garbage".into(),
        };
        assert!(error.to_string().contains("req-1:purge:0"), "{error}");
        let error = LedgerError::MismatchedRequest {
            ledger: RequestId::new("a").expect("test id"),
            found: RequestId::new("b").expect("test id"),
        };
        assert!(error.to_string().contains("journal a"), "{error}");
    }
}
