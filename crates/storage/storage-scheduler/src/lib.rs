//! Durable, append-only checkpoints for storage jobs.
//!
//! A journal is the source of truth for job progress. Callers should record a
//! checkpoint only after the corresponding side effect is safe to retry or has
//! completed. Reopening a journal replays committed records and discards a
//! possibly torn final record.
//!
//! On top of the journal sits execution admission control. Planning decides
//! which operations a policy needs; [`admit`] decides which of them may start
//! now, under concurrency limits, an operation budget, a pause and a minimum
//! residence window. A limit only ever holds work back: every offered operation
//! comes back either admitted or deferred with the limit that deferred it, so a
//! budget never silently weakens a durability requirement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use storage_model::{ReplicaId, ResourceId};

const FORMAT_VERSION: &str = "1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JobEvent {
    Started,
    Checkpoint { name: String, completed: bool },
    Finished,
    Failed { reason: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalRecord {
    pub event_id: String,
    pub sequence: u64,
    pub event: JobEvent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobJournal {
    records: Vec<JournalRecord>,
    event_ids: BTreeMap<String, JobEvent>,
}

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    InvalidRecord { line: usize },
    InvalidTransition,
    EventIdConflict,
}

impl From<io::Error> for JournalError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl JobJournal {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            event_ids: BTreeMap::new(),
        }
    }

    pub fn records(&self) -> &[JournalRecord] {
        &self.records
    }

    /// Open and replay a journal. A non-newline-terminated final record is
    /// treated as an interrupted append; malformed complete records fail closed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)?;
        Self::replay(file)
    }

    fn replay(file: File) -> Result<Self, JournalError> {
        let mut journal = Self::new();
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut line_number = 0;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            line_number += 1;
            if line.last() != Some(&b'\n') {
                let length = reader.get_ref().metadata()?.len();
                reader.get_ref().set_len(length - line.len() as u64)?;
                break;
            }
            line.pop();
            let record =
                decode_record(&line).ok_or(JournalError::InvalidRecord { line: line_number })?;
            journal.apply(record, false)?;
        }
        Ok(journal)
    }

    /// Append an event durably. Repeating the same event ID and payload is a
    /// no-op; reusing an ID for different content is rejected.
    pub fn append(
        &mut self,
        path: impl AsRef<Path>,
        event_id: impl Into<String>,
        event: JobEvent,
    ) -> Result<u64, JournalError> {
        let event_id = event_id.into();
        if let Some(previous) = self.event_ids.get(&event_id) {
            return if previous == &event {
                Ok(self
                    .records
                    .iter()
                    .find(|record| record.event_id == event_id)
                    .unwrap()
                    .sequence)
            } else {
                Err(JournalError::EventIdConflict)
            };
        }
        let sequence = self.records.len() as u64 + 1;
        let record = JournalRecord {
            event_id,
            sequence,
            event,
        };
        validate_transition(
            self.records.last().map(|record| &record.event),
            &record.event,
        )?;
        let encoded = encode_record(&record)?;
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(encoded.as_bytes())?;
        file.sync_all()?;
        self.apply(record, true)?;
        Ok(sequence)
    }

    fn apply(&mut self, record: JournalRecord, _persisted: bool) -> Result<(), JournalError> {
        if record.sequence != self.records.len() as u64 + 1
            || self.event_ids.contains_key(&record.event_id)
        {
            return Err(JournalError::InvalidTransition);
        }
        validate_transition(
            self.records.last().map(|record| &record.event),
            &record.event,
        )?;
        self.event_ids
            .insert(record.event_id.clone(), record.event.clone());
        self.records.push(record);
        Ok(())
    }
}

impl Default for JobJournal {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_transition(previous: Option<&JobEvent>, next: &JobEvent) -> Result<(), JournalError> {
    let valid = match (previous, next) {
        (None, JobEvent::Started) => true,
        (Some(JobEvent::Started | JobEvent::Checkpoint { .. }), JobEvent::Checkpoint { .. }) => {
            true
        }
        (
            Some(JobEvent::Started | JobEvent::Checkpoint { .. }),
            JobEvent::Finished | JobEvent::Failed { .. },
        ) => true,
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(JournalError::InvalidTransition)
    }
}

fn encode_record(record: &JournalRecord) -> Result<String, JournalError> {
    let mut fields = vec![
        FORMAT_VERSION.to_owned(),
        record.sequence.to_string(),
        encode_field(&record.event_id)?,
    ];
    match &record.event {
        JobEvent::Started => fields.push("started".to_owned()),
        JobEvent::Checkpoint { name, completed } => {
            fields.push("checkpoint".to_owned());
            fields.push(encode_field(name)?);
            fields.push(if *completed { "1" } else { "0" }.to_owned());
        }
        JobEvent::Finished => fields.push("finished".to_owned()),
        JobEvent::Failed { reason } => {
            fields.push("failed".to_owned());
            fields.push(encode_field(reason)?);
        }
    }
    Ok(format!("{}\n", fields.join("\t")))
}

fn decode_record(line: &[u8]) -> Option<JournalRecord> {
    let line = std::str::from_utf8(line).ok()?;
    let fields: Vec<_> = line.split('\t').collect();
    if fields.len() < 4 || fields[0] != FORMAT_VERSION {
        return None;
    }
    let sequence = fields[1].parse().ok()?;
    let event_id = decode_field(fields[2])?;
    let event = match fields[3..] {
        ["started"] => JobEvent::Started,
        ["checkpoint", name, completed @ ("0" | "1")] => JobEvent::Checkpoint {
            name: decode_field(name)?,
            completed: completed == "1",
        },
        ["finished"] => JobEvent::Finished,
        ["failed", reason] => JobEvent::Failed {
            reason: decode_field(reason)?,
        },
        _ => return None,
    };
    Some(JournalRecord {
        event_id,
        sequence,
        event,
    })
}

fn encode_field(value: &str) -> Result<String, JournalError> {
    // Empty is the only value that cannot be stored: the decoder treats an
    // empty field as malformed, so accepting it here would record a line that
    // replay refuses. Tab, newline and carriage return are separators in the
    // record; they round-trip through the escapes below. Rejecting them used
    // to make those escapes unreachable, so a checkpoint whose name contained
    // a tab could never be recorded.
    //
    // Percent is escaped first so it must precede the other escapes: the
    // decoder reads `%25` back as `%`, so a value like `disk 95% full` round
    // trips unchanged, and escaping `%` first keeps the escapes this function
    // writes from being re-escaped by the later replacements.
    if value.is_empty() {
        return Err(JournalError::InvalidTransition);
    }
    Ok(value
        .replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D"))
}

fn decode_field(value: &str) -> Option<String> {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character == '%' {
            let code = format!("{}{}", chars.next()?, chars.next()?);
            decoded.push(match code.as_str() {
                "25" => '%',
                "09" => '\t',
                "0A" => '\n',
                "0D" => '\r',
                _ => return None,
            });
        } else {
            decoded.push(character);
        }
    }
    if decoded.is_empty() {
        None
    } else {
        Some(decoded)
    }
}

/// What one storage operation acts on.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OperationTarget {
    pub resource: ResourceId,
    pub replica: ReplicaId,
}

/// One operation an executor is asking to start.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    /// Stable identity for the operation. The journal records it, so a retried
    /// request cannot start the same work twice.
    pub id: String,
    pub target: OperationTarget,
    /// When the replica was last written, taken from replica facts. `None` means
    /// it has never been written, so there is no residence to protect.
    pub last_write_unix: Option<u64>,
}

/// Operational limits on starting storage work (REQ-STO-010).
///
/// A limit of zero admits nothing. That is a valid way to hold work back, and
/// deferral keeps the held work owed rather than cancelling it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionLimits {
    /// Operations in flight at once, across every resource.
    pub max_concurrent_operations: usize,
    /// Operations in flight at once on a single resource.
    pub max_concurrent_per_resource: usize,
    /// Operations that may be started in the current budget window.
    pub operation_budget: usize,
    /// A replica written within this many seconds is left alone, so repeated
    /// scheduling cannot churn the same copy. `0` disables the check.
    pub minimum_residence_seconds: u64,
    /// An explicit operational pause. Nothing starts; nothing is dropped.
    pub paused: bool,
}

/// An operation that has started and not finished.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InFlightOperation {
    pub id: String,
    /// What the operation holds, when the executor knows. An id recovered from
    /// a journal carries no attribution, so it counts toward the global
    /// concurrency limit only; over-subscription cannot hide behind it.
    pub holds: Option<OperationTarget>,
}

/// What the executor is already doing and what this window has spent.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecutionState {
    pub in_flight: Vec<InFlightOperation>,
    /// Operations started in this budget window, finished or not. A budget
    /// counts starts, so a restart cannot spend the same budget twice.
    pub consumed_operations: usize,
}

impl ExecutionState {
    /// Rebuild state from a durable journal, so limits survive a restart instead
    /// of living only in the memory of the process that set them.
    ///
    /// Each distinct checkpoint name is one operation: a name recorded with
    /// `completed: true` has finished, a name recorded only as pending is still
    /// in flight. Both were started, so both count against the budget. The
    /// journal records no attribution, so recovered operations hold `None`.
    pub fn from_journal(journal: &JobJournal) -> Self {
        let mut started = BTreeSet::new();
        let mut finished = BTreeSet::new();
        for record in journal.records() {
            if let JobEvent::Checkpoint { name, completed } = &record.event {
                started.insert(name.clone());
                if *completed {
                    finished.insert(name.clone());
                }
            }
        }
        let in_flight = started
            .difference(&finished)
            .map(|name| InFlightOperation {
                id: name.clone(),
                holds: None,
            })
            .collect();
        Self {
            in_flight,
            consumed_operations: started.len(),
        }
    }
}

/// Why an operation may not start now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Deferral {
    /// The scheduler is paused.
    Paused,
    /// This operation id is already in flight, so starting it again would
    /// duplicate work the journal already records.
    AlreadyInFlight,
    /// Another operation is already working on this replica.
    ReplicaBusy(ReplicaId),
    /// The replica was written too recently to touch again.
    MinimumResidence { eligible_at_unix: u64 },
    /// The global concurrency limit is reached.
    ConcurrencyLimit { limit: usize },
    /// This resource is at its per-resource concurrency limit.
    ResourceConcurrencyLimit { resource: ResourceId, limit: usize },
    /// The operation budget for this window is spent.
    BudgetExhausted { budget: usize },
}

/// The outcome of one admission decision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Admission {
    /// Operations that may start now, in the order they were offered. The caller
    /// sets priority by ordering the request.
    pub admitted: Vec<String>,
    /// Operations held back, each with the limit that held it. This work is
    /// still owed; a later call offers it again.
    pub deferred: Vec<(String, Deferral)>,
    /// Operations in flight before this request, so an executor already over
    /// its current limit stays visible instead of being quietly drained.
    pub in_flight_operations: usize,
    /// Budget left in this window once the admitted operations are counted.
    pub remaining_budget: usize,
}

impl Admission {
    pub fn is_admitted(&self, id: &str) -> bool {
        self.admitted.iter().any(|admitted| admitted == id)
    }

    /// Every operation still owed, in the order it was offered.
    pub fn outstanding(&self) -> Vec<&str> {
        self.deferred.iter().map(|(id, _)| id.as_str()).collect()
    }
}

/// Ambiguous input, rejected before anything is admitted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScheduleError {
    /// An operation id the journal could not record: empty, or holding one of
    /// the characters it uses as a field separator.
    InvalidOperationId(String),
    /// The same operation id was offered twice, or is in flight twice.
    DuplicateOperation(String),
}

/// Decide which of the offered operations may start now.
///
/// Checks are ordered so the reason reported for an operation is stable
/// whatever else happens to be running: identity and churn first, because they
/// are properties of the operation itself, then load, because that changes from
/// call to call. `now_unix` is supplied by the caller so a decision never reads
/// a wall clock behind the caller's back and identical inputs give an identical
/// outcome.
///
/// Offering an id that is already in flight is a retry, not an error: it comes
/// back deferred as [`Deferral::AlreadyInFlight`] and spends no budget.
pub fn admit(
    now_unix: u64,
    limits: &ExecutionLimits,
    state: &ExecutionState,
    requested: &[Operation],
) -> Result<Admission, ScheduleError> {
    validate_request(state, requested)?;

    let in_flight_operations = state.in_flight.len();
    let mut consumed = state.consumed_operations;
    if limits.paused {
        return Ok(Admission {
            admitted: Vec::new(),
            deferred: requested
                .iter()
                .map(|operation| (operation.id.clone(), Deferral::Paused))
                .collect(),
            in_flight_operations,
            remaining_budget: limits.operation_budget.saturating_sub(consumed),
        });
    }

    let mut running = in_flight_operations;
    let mut in_flight_ids: BTreeSet<&str> = BTreeSet::new();
    let mut per_resource: BTreeMap<&ResourceId, usize> = BTreeMap::new();
    let mut busy_replicas: BTreeSet<&ReplicaId> = BTreeSet::new();
    for held in &state.in_flight {
        in_flight_ids.insert(held.id.as_str());
        if let Some(target) = &held.holds {
            *per_resource.entry(&target.resource).or_default() += 1;
            busy_replicas.insert(&target.replica);
        }
    }

    let mut admitted = Vec::new();
    let mut deferred = Vec::new();
    for operation in requested {
        let held = per_resource
            .get(&operation.target.resource)
            .copied()
            .unwrap_or(0);
        let reason = if in_flight_ids.contains(operation.id.as_str()) {
            Some(Deferral::AlreadyInFlight)
        } else if busy_replicas.contains(&operation.target.replica) {
            Some(Deferral::ReplicaBusy(operation.target.replica.clone()))
        } else if let Some(eligible_at_unix) = residence_barrier(now_unix, limits, operation) {
            Some(Deferral::MinimumResidence { eligible_at_unix })
        } else if running >= limits.max_concurrent_operations {
            Some(Deferral::ConcurrencyLimit {
                limit: limits.max_concurrent_operations,
            })
        } else if held >= limits.max_concurrent_per_resource {
            Some(Deferral::ResourceConcurrencyLimit {
                resource: operation.target.resource.clone(),
                limit: limits.max_concurrent_per_resource,
            })
        } else if consumed >= limits.operation_budget {
            Some(Deferral::BudgetExhausted {
                budget: limits.operation_budget,
            })
        } else {
            None
        };

        match reason {
            Some(reason) => deferred.push((operation.id.clone(), reason)),
            None => {
                admitted.push(operation.id.clone());
                in_flight_ids.insert(operation.id.as_str());
                busy_replicas.insert(&operation.target.replica);
                *per_resource.entry(&operation.target.resource).or_default() += 1;
                running += 1;
                consumed += 1;
            }
        }
    }

    Ok(Admission {
        admitted,
        deferred,
        in_flight_operations,
        remaining_budget: limits.operation_budget.saturating_sub(consumed),
    })
}

/// The instant the replica becomes eligible again, when it is not eligible now.
fn residence_barrier(
    now_unix: u64,
    limits: &ExecutionLimits,
    operation: &Operation,
) -> Option<u64> {
    if limits.minimum_residence_seconds == 0 {
        return None;
    }
    let written = operation.last_write_unix?;
    let eligible_at = written.saturating_add(limits.minimum_residence_seconds);
    (eligible_at > now_unix).then_some(eligible_at)
}

fn validate_request(state: &ExecutionState, requested: &[Operation]) -> Result<(), ScheduleError> {
    let mut in_flight = BTreeSet::new();
    for held in &state.in_flight {
        check_id(&held.id)?;
        if !in_flight.insert(held.id.as_str()) {
            return Err(ScheduleError::DuplicateOperation(held.id.clone()));
        }
    }
    let mut offered = BTreeSet::new();
    for operation in requested {
        check_id(&operation.id)?;
        if !offered.insert(operation.id.as_str()) {
            return Err(ScheduleError::DuplicateOperation(operation.id.clone()));
        }
    }
    Ok(())
}

/// An id the journal could not encode would admit work that cannot be recorded
/// durably, and work that cannot be recorded cannot be recovered. Reject it
/// here rather than at the append that follows it.
fn check_id(id: &str) -> Result<(), ScheduleError> {
    let encodable = !id.is_empty()
        && !id
            .bytes()
            .any(|byte| byte == b'\t' || byte == b'\n' || byte == b'\r');
    if encodable {
        Ok(())
    } else {
        Err(ScheduleError::InvalidOperationId(id.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::{JobEvent, JobJournal, JournalError};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ukiyo-job-journal-{nonce}.log"))
    }

    #[test]
    fn replay_restores_checkpoints_and_duplicate_events_are_idempotent() {
        let path = path();
        let mut journal = JobJournal::open(&path).unwrap();
        assert_eq!(
            journal.append(&path, "start", JobEvent::Started).unwrap(),
            1
        );
        let checkpoint = JobEvent::Checkpoint {
            name: "copy blob".into(),
            completed: true,
        };
        assert_eq!(
            journal.append(&path, "copy-1", checkpoint.clone()).unwrap(),
            2
        );
        assert_eq!(journal.append(&path, "copy-1", checkpoint).unwrap(), 2);

        let mut restored = JobJournal::open(&path).unwrap();
        assert_eq!(restored.records(), journal.records());
        assert_eq!(
            restored.append(&path, "done", JobEvent::Finished).unwrap(),
            3
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovery_discards_a_torn_final_append_and_continues_sequence() {
        let path = path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "start", JobEvent::Started).unwrap();
        use std::io::Write;
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"1\t2\tpartial")
            .unwrap();

        let mut restored = JobJournal::open(&path).unwrap();
        assert_eq!(restored.records().len(), 1);
        assert_eq!(
            restored.append(&path, "done", JobEvent::Finished).unwrap(),
            2
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_checkpoint_name_with_separators_round_trips() {
        let path = path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "start", JobEvent::Started).unwrap();
        let checkpoint = JobEvent::Checkpoint {
            name: "copy\tblob\nline\rdone".into(),
            completed: false,
        };
        let failed = JobEvent::Failed {
            reason: "read timed out\r\n".into(),
        };

        journal.append(&path, "copy-1", checkpoint.clone()).unwrap();
        journal.append(&path, "fail-1", failed.clone()).unwrap();

        let restored = JobJournal::open(&path).unwrap();
        assert_eq!(restored.records()[1].event, checkpoint);
        assert_eq!(restored.records()[2].event, failed);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn an_empty_field_is_still_refused() {
        let path = path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "start", JobEvent::Started).unwrap();
        assert!(matches!(
            journal.append(
                &path,
                "copy-1",
                JobEvent::Checkpoint {
                    name: String::new(),
                    completed: false
                }
            ),
            Err(JournalError::InvalidTransition)
        ));
        // The refusal wrote no record.
        assert_eq!(JobJournal::open(&path).unwrap().records().len(), 1);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_field_with_a_percent_round_trips() {
        let path = path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "start", JobEvent::Started).unwrap();
        let checkpoint = JobEvent::Checkpoint {
            name: "disk 95% full".into(),
            completed: false,
        };
        let failed = JobEvent::Failed {
            reason: "quota 100% used".into(),
        };

        journal.append(&path, "copy-1", checkpoint.clone()).unwrap();
        journal.append(&path, "fail-1", failed.clone()).unwrap();

        let restored = JobJournal::open(&path).unwrap();
        assert_eq!(restored.records()[1].event, checkpoint);
        assert_eq!(restored.records()[2].event, failed);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_conflicting_ids_and_events_after_terminal_state() {
        let path = path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "start", JobEvent::Started).unwrap();
        assert!(matches!(
            journal.append(&path, "start", JobEvent::Finished),
            Err(JournalError::EventIdConflict)
        ));
        journal.append(&path, "finish", JobEvent::Finished).unwrap();
        assert!(matches!(
            journal.append(
                &path,
                "again",
                JobEvent::Checkpoint {
                    name: "copy".into(),
                    completed: false
                }
            ),
            Err(JournalError::InvalidTransition)
        ));
        fs::remove_file(path).unwrap();
    }
}

#[cfg(test)]
mod admission_tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use storage_model::{ReplicaId, ResourceId};

    use super::{
        Deferral, ExecutionLimits, ExecutionState, InFlightOperation, JobEvent, JobJournal,
        Operation, OperationTarget, ScheduleError, admit,
    };

    const NOW: u64 = 10_000;

    fn limits() -> ExecutionLimits {
        ExecutionLimits {
            max_concurrent_operations: 2,
            max_concurrent_per_resource: 2,
            operation_budget: 10,
            minimum_residence_seconds: 0,
            paused: false,
        }
    }

    fn operation(id: &str, resource: &str, replica: &str) -> Operation {
        Operation {
            id: id.into(),
            target: OperationTarget {
                resource: ResourceId(resource.into()),
                replica: ReplicaId(replica.into()),
            },
            last_write_unix: None,
        }
    }

    fn in_flight(id: &str, resource: &str, replica: &str) -> InFlightOperation {
        InFlightOperation {
            id: id.into(),
            holds: Some(OperationTarget {
                resource: ResourceId(resource.into()),
                replica: ReplicaId(replica.into()),
            }),
        }
    }

    fn idle() -> ExecutionState {
        ExecutionState {
            in_flight: Vec::new(),
            consumed_operations: 0,
        }
    }

    fn journal_path() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ukiyo-admission-{nonce}.log"))
    }

    #[test]
    fn admits_up_to_the_concurrency_limit_and_defers_the_rest() {
        let requested = vec![
            operation("a", "r1", "c1"),
            operation("b", "r2", "c2"),
            operation("c", "r3", "c3"),
        ];

        let admission = admit(NOW, &limits(), &idle(), &requested).unwrap();

        assert_eq!(admission.admitted, vec!["a", "b"]);
        assert_eq!(
            admission.deferred,
            vec![("c".to_owned(), Deferral::ConcurrencyLimit { limit: 2 })]
        );
        assert_eq!(admission.outstanding(), vec!["c"]);
    }

    #[test]
    fn caps_concurrent_operations_on_one_resource() {
        let mut limits = limits();
        limits.max_concurrent_operations = 5;
        limits.max_concurrent_per_resource = 1;
        let requested = vec![operation("a", "r1", "c1"), operation("b", "r1", "c2")];

        let admission = admit(NOW, &limits, &idle(), &requested).unwrap();

        assert_eq!(admission.admitted, vec!["a"]);
        assert_eq!(
            admission.deferred,
            vec![(
                "b".to_owned(),
                Deferral::ResourceConcurrencyLimit {
                    resource: ResourceId("r1".into()),
                    limit: 1
                }
            )]
        );
    }

    #[test]
    fn operations_already_in_flight_count_against_the_limits() {
        let state = ExecutionState {
            in_flight: vec![
                in_flight("x", "r1", "c1"),
                in_flight("y", "r2", "c2"),
                // Recovered from a journal, so its target is unknown. It still
                // occupies a concurrency slot.
                InFlightOperation {
                    id: "z".into(),
                    holds: None,
                },
            ],
            consumed_operations: 3,
        };

        let admission = admit(NOW, &limits(), &state, &[operation("a", "r3", "c3")]).unwrap();

        // Three in flight against a limit of two: the over-subscription stays
        // visible and nothing new starts.
        assert_eq!(admission.in_flight_operations, 3);
        assert!(admission.admitted.is_empty());
        assert_eq!(
            admission.deferred,
            vec![("a".to_owned(), Deferral::ConcurrencyLimit { limit: 2 })]
        );
    }

    #[test]
    fn retrying_an_in_flight_operation_starts_nothing_and_spends_no_budget() {
        let state = ExecutionState {
            in_flight: vec![in_flight("a", "r1", "c1")],
            consumed_operations: 1,
        };

        let admission = admit(NOW, &limits(), &state, &[operation("a", "r1", "c1")]).unwrap();

        assert!(admission.admitted.is_empty());
        assert_eq!(
            admission.deferred,
            vec![("a".to_owned(), Deferral::AlreadyInFlight)]
        );
        assert_eq!(admission.remaining_budget, 9);
    }

    #[test]
    fn the_budget_counts_starts_and_reports_what_is_left() {
        let mut limits = limits();
        limits.max_concurrent_operations = 5;
        limits.operation_budget = 1;
        let requested = vec![operation("a", "r1", "c1"), operation("b", "r2", "c2")];

        let admission = admit(NOW, &limits, &idle(), &requested).unwrap();

        assert_eq!(admission.admitted, vec!["a"]);
        assert_eq!(admission.remaining_budget, 0);
        assert_eq!(
            admission.deferred,
            vec![("b".to_owned(), Deferral::BudgetExhausted { budget: 1 })]
        );
    }

    #[test]
    fn a_pause_defers_everything_and_drops_nothing() {
        let mut limits = limits();
        limits.paused = true;
        let requested = vec![operation("a", "r1", "c1"), operation("b", "r2", "c2")];

        let admission = admit(NOW, &limits, &idle(), &requested).unwrap();

        assert!(admission.admitted.is_empty());
        assert_eq!(
            admission.deferred,
            vec![
                ("a".to_owned(), Deferral::Paused),
                ("b".to_owned(), Deferral::Paused)
            ]
        );
        assert_eq!(admission.outstanding(), vec!["a", "b"]);
    }

    #[test]
    fn minimum_residence_defers_only_a_write_inside_the_window() {
        let mut limits = limits();
        limits.minimum_residence_seconds = 60;
        let mut too_recent = operation("a", "r1", "c1");
        too_recent.last_write_unix = Some(NOW - 59);
        let mut exactly_resident = operation("b", "r2", "c2");
        exactly_resident.last_write_unix = Some(NOW - 60);

        let admission = admit(
            NOW,
            &limits,
            &idle(),
            // "c" was never written, so there is no residence to protect.
            &[too_recent, exactly_resident, operation("c", "r3", "c3")],
        )
        .unwrap();

        assert_eq!(
            admission.deferred,
            vec![(
                "a".to_owned(),
                Deferral::MinimumResidence {
                    eligible_at_unix: NOW + 1
                }
            )]
        );
        assert_eq!(admission.admitted, vec!["b", "c"]);
    }

    #[test]
    fn only_one_operation_touches_a_replica_at_a_time() {
        let mut limits = limits();
        limits.max_concurrent_operations = 5;
        let state = ExecutionState {
            in_flight: vec![in_flight("x", "r1", "c1")],
            consumed_operations: 1,
        };

        let admission = admit(
            NOW,
            &limits,
            &state,
            &[operation("a", "r2", "c1"), operation("b", "r2", "c2")],
        )
        .unwrap();

        assert_eq!(
            admission.deferred,
            vec![(
                "a".to_owned(),
                Deferral::ReplicaBusy(ReplicaId("c1".into()))
            )]
        );
        assert_eq!(admission.admitted, vec!["b"]);

        // The same exclusion holds within one request.
        let batch = admit(
            NOW,
            &limits,
            &idle(),
            &[operation("a", "r1", "c9"), operation("b", "r2", "c9")],
        )
        .unwrap();

        assert_eq!(batch.admitted, vec!["a"]);
        assert_eq!(
            batch.deferred,
            vec![(
                "b".to_owned(),
                Deferral::ReplicaBusy(ReplicaId("c9".into()))
            )]
        );
    }

    #[test]
    fn a_limit_never_drops_work() {
        let mut limits = limits();
        limits.max_concurrent_operations = 1;
        limits.operation_budget = 1;
        let requested: Vec<Operation> = (0..5)
            .map(|index| {
                operation(
                    &format!("op-{index}"),
                    &format!("r{index}"),
                    &format!("c{index}"),
                )
            })
            .collect();

        let admission = admit(NOW, &limits, &idle(), &requested).unwrap();

        assert_eq!(
            admission.admitted.len() + admission.deferred.len(),
            requested.len()
        );
        let mut accounted: Vec<&str> = admission.admitted.iter().map(String::as_str).collect();
        accounted.extend(admission.outstanding());
        accounted.sort_unstable();
        let mut offered: Vec<&str> = requested.iter().map(|op| op.id.as_str()).collect();
        offered.sort_unstable();
        assert_eq!(accounted, offered);
        for (id, _) in &admission.deferred {
            assert!(!admission.is_admitted(id));
        }
    }

    #[test]
    fn a_recovered_journal_counts_starts_and_pending_work() {
        let path = journal_path();
        let mut journal = JobJournal::open(&path).unwrap();
        journal.append(&path, "start", JobEvent::Started).unwrap();
        journal
            .append(
                &path,
                "copy-a-open",
                JobEvent::Checkpoint {
                    name: "copy-a".into(),
                    completed: false,
                },
            )
            .unwrap();
        journal
            .append(
                &path,
                "copy-b-open",
                JobEvent::Checkpoint {
                    name: "copy-b".into(),
                    completed: false,
                },
            )
            .unwrap();
        journal
            .append(
                &path,
                "copy-b-done",
                JobEvent::Checkpoint {
                    name: "copy-b".into(),
                    completed: true,
                },
            )
            .unwrap();

        // Restart: the process is gone, the journal is not.
        let reopened = JobJournal::open(&path).unwrap();
        let recovered = ExecutionState::from_journal(&reopened);

        // Three checkpoint records name two operations. copy-b finished, copy-a
        // did not, and both were started, so both count against the budget.
        assert_eq!(recovered.consumed_operations, 2);
        assert_eq!(
            recovered.in_flight,
            vec![InFlightOperation {
                id: "copy-a".into(),
                holds: None
            }]
        );

        let mut limits = limits();
        limits.max_concurrent_operations = 1;
        let admission =
            admit(NOW, &limits, &recovered, &[operation("copy-c", "r1", "c1")]).unwrap();

        assert!(admission.admitted.is_empty());
        assert_eq!(admission.in_flight_operations, 1);
        assert_eq!(admission.remaining_budget, 8);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn an_id_the_journal_could_not_record_is_rejected() {
        assert_eq!(
            admit(NOW, &limits(), &idle(), &[operation("", "r1", "c1")]),
            Err(ScheduleError::InvalidOperationId(String::new()))
        );
        assert_eq!(
            admit(NOW, &limits(), &idle(), &[operation("a\tb", "r1", "c1")]),
            Err(ScheduleError::InvalidOperationId("a\tb".to_owned()))
        );
    }

    #[test]
    fn ambiguous_requests_fail_closed() {
        assert_eq!(
            admit(
                NOW,
                &limits(),
                &idle(),
                &[operation("a", "r1", "c1"), operation("a", "r2", "c2")]
            ),
            Err(ScheduleError::DuplicateOperation("a".to_owned()))
        );

        let doubled = ExecutionState {
            in_flight: vec![in_flight("x", "r1", "c1"), in_flight("x", "r2", "c2")],
            consumed_operations: 2,
        };
        assert_eq!(
            admit(NOW, &limits(), &doubled, &[]),
            Err(ScheduleError::DuplicateOperation("x".to_owned()))
        );
    }
}
