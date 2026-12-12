//! Durable, append-only checkpoints for storage jobs.
//!
//! A journal is the source of truth for job progress. Callers should record a
//! checkpoint only after the corresponding side effect is safe to retry or has
//! completed. Reopening a journal replays committed records and discards a
//! possibly torn final record.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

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
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| byte == b'\t' || byte == b'\n' || byte == b'\r')
    {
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
