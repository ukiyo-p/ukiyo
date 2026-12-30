//! Audit records carried inside the job journal's one free-form field.
//!
//! #11 owns the journal's event vocabulary — `Started`, `Checkpoint { name,
//! completed }`, `Finished`, `Failed` — and that is all a record can be. A deletion
//! has to say more than which step ran: which object went, which blobs it took,
//! which copies that amounted to, when the restoration window closes, and which
//! policy decision allowed it. Writing a second journal for cleanup would put
//! deletions outside the one place job progress is proven durable, so each janitor
//! record is encoded into `name` and decoded back on replay.
//!
//! Field values cannot be split by a separator character. `storage_model::BlobId`
//! is an unconstrained `String`, so a blob identifier can contain any character a
//! separator could be, and a payload that decoded into the wrong number of fields
//! would rebuild a deletion that never happened. Every field is therefore
//! length-prefixed, which round-trips any character including the tab, newline and
//! carriage return `storage_scheduler` escapes when it writes the line.
//!
//! A payload that does not decode is an error, never a partially reconstructed
//! ledger entry: [`crate::Janitor::open`] fails closed rather than guess what was
//! deleted.

use archive_core::ObjectId;
use storage_model::{BlobId, ReplicaId};

use crate::{DeletionOrigin, LedgerError, Permission, RequestId};

/// Written first in every payload, so a record from a future format is refused
/// rather than read with the wrong field order.
const RECORD_KIND: &str = "janitor";
/// The field layout this module can read and write.
const RECORD_VERSION: u64 = 1;

/// The recorded release of one object's content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReleaseRecord {
    pub(crate) request: RequestId,
    pub(crate) object: ObjectId,
    pub(crate) origin: DeletionOrigin,
    pub(crate) requested_at_unix: u64,
    pub(crate) restorable_until_unix: u64,
    pub(crate) permission: Permission,
    /// The deletion's scope, in catalog order. A replay purges exactly this list,
    /// whatever the entry points at by then.
    pub(crate) blobs: Vec<BlobId>,
}

/// One recorded step of a purge: the moment a blob's removal was attempted, and the
/// moment it was proven gone. `purged_at_unix` is absent on the attempt record,
/// which is what tells a replay the side effect must be repeated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PurgeRecord {
    pub(crate) request: RequestId,
    pub(crate) object: ObjectId,
    pub(crate) blob: BlobId,
    /// The copies this step retires. Recorded rather than re-derived, so a resumed
    /// janitor reports the deletion the run that made it made, even after the
    /// snapshot has moved on.
    pub(crate) replicas: Vec<ReplicaId>,
    /// Bytes those copies held.
    pub(crate) bytes: u64,
    pub(crate) attempted_at_unix: u64,
    pub(crate) purged_at_unix: Option<u64>,
}

/// The recorded withdrawal of a release, inside its restoration window.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RestoreRecord {
    pub(crate) request: RequestId,
    pub(crate) object: ObjectId,
    pub(crate) restored_at_unix: u64,
    pub(crate) restorable_until_unix: u64,
}

/// What one journal payload turned out to be.
pub(crate) enum Decoded {
    Release(ReleaseRecord),
    Purge(PurgeRecord),
    Restore(RestoreRecord),
}

/// Begin a payload: format tag, layout version, record kind, owning request.
fn begin(kind: &str, request: &RequestId) -> String {
    let mut payload = String::new();
    push(&mut payload, RECORD_KIND);
    push(&mut payload, &RECORD_VERSION.to_string());
    push(&mut payload, kind);
    push(&mut payload, request.as_str());
    payload
}

/// Encode a release payload, ending with the blobs the deletion covers.
pub(crate) fn encode_release(record: &ReleaseRecord) -> String {
    let mut payload = begin("release", &record.request);
    push(&mut payload, &record.object.to_string());
    push(&mut payload, record.origin.as_str());
    push(&mut payload, &record.requested_at_unix.to_string());
    push(&mut payload, &record.restorable_until_unix.to_string());
    match &record.permission {
        Permission::Unrequired { blobs } => {
            push(&mut payload, "unrequired");
            push(&mut payload, &blobs.to_string());
        }
        Permission::LapsedSharing { blobs, shared } => {
            push(&mut payload, "lapsed-sharing");
            push(&mut payload, &format!("{blobs}:{shared}"));
        }
    }
    push_list(&mut payload, &record.blobs, |blob| blob.0.clone());
    payload
}

/// Encode one purge step. The record kind carries whether the removal is proven, so
/// a replay never mistakes an attempt for a completion.
pub(crate) fn encode_purge(record: &PurgeRecord) -> String {
    let mut payload = begin(
        if record.purged_at_unix.is_some() {
            "purged"
        } else {
            "purge-attempt"
        },
        &record.request,
    );
    push(&mut payload, &record.object.to_string());
    push(&mut payload, &record.blob.0);
    push_list(&mut payload, &record.replicas, |replica| replica.0.clone());
    push(&mut payload, &record.bytes.to_string());
    push(&mut payload, &record.attempted_at_unix.to_string());
    push(
        &mut payload,
        &record
            .purged_at_unix
            .map(|instant| instant.to_string())
            .unwrap_or_default(),
    );
    payload
}

/// Encode a restore payload.
pub(crate) fn encode_restore(record: &RestoreRecord) -> String {
    let mut payload = begin("restore", &record.request);
    push(&mut payload, &record.object.to_string());
    push(&mut payload, &record.restored_at_unix.to_string());
    push(&mut payload, &record.restorable_until_unix.to_string());
    payload
}

/// Read a payload back. `event_id` exists only to say which record was unreadable:
/// a payload that does not decode is a fault an operator has to see, not a record to
/// skip.
pub(crate) fn decode(event_id: &str, payload: &str) -> Result<Decoded, LedgerError> {
    let mut chars = payload.chars();
    let unknown = || LedgerError::UnknownRecord {
        event_id: event_id.to_string(),
        name: payload.to_string(),
    };
    if take(&mut chars).as_deref() != Some(RECORD_KIND) {
        return Err(unknown());
    }
    if take(&mut chars).as_deref() != Some(RECORD_VERSION.to_string().as_str()) {
        return Err(unknown());
    }
    let kind = take(&mut chars).ok_or_else(unknown)?;
    let request = take(&mut chars)
        .and_then(|body| RequestId::new(body).ok())
        .ok_or_else(unknown)?;
    let object = take(&mut chars)
        .and_then(|text| ObjectId::parse(&text).ok())
        .ok_or_else(unknown)?;
    match kind.as_str() {
        "release" => {
            let origin = DeletionOrigin::parse(&take(&mut chars).ok_or_else(unknown)?)
                .ok_or_else(unknown)?;
            let requested_at_unix = number64(&mut chars).ok_or_else(unknown)?;
            let restorable_until_unix = number64(&mut chars).ok_or_else(unknown)?;
            let permission_kind = take(&mut chars).ok_or_else(unknown)?;
            let permission_value = take(&mut chars).ok_or_else(unknown)?;
            let permission = match permission_kind.as_str() {
                "unrequired" => Permission::Unrequired {
                    blobs: number_value(&permission_value).ok_or_else(unknown)?,
                },
                "lapsed-sharing" => {
                    let mut parts = permission_value.splitn(2, ':');
                    let (Some(blobs), Some(shared)) = (parts.next(), parts.next()) else {
                        return Err(unknown());
                    };
                    Permission::LapsedSharing {
                        blobs: number_value(blobs).ok_or_else(unknown)?,
                        shared: number_value(shared).ok_or_else(unknown)?,
                    }
                }
                _ => return Err(unknown()),
            };
            let blobs = take_list(&mut chars).ok_or_else(unknown)?;
            if chars.next().is_some() {
                return Err(unknown());
            }
            Ok(Decoded::Release(ReleaseRecord {
                request,
                object,
                origin,
                requested_at_unix,
                restorable_until_unix,
                permission,
                blobs: blobs.into_iter().map(BlobId).collect(),
            }))
        }
        "purge-attempt" | "purged" => {
            let blob = BlobId(take(&mut chars).ok_or_else(unknown)?);
            let replicas = take_list(&mut chars).ok_or_else(unknown)?;
            let bytes = number64(&mut chars).ok_or_else(unknown)?;
            let attempted_at_unix = number64(&mut chars).ok_or_else(unknown)?;
            let stored_instant = take(&mut chars).ok_or_else(unknown)?;
            let proven = kind == "purged";
            // An attempt with an instant, or a completion without one, would let a
            // replay either skip a delete it never proved or report a deletion it
            // cannot date.
            let purged_at_unix = match (proven, stored_instant.is_empty()) {
                (true, false) => Some(number64_value(&stored_instant).ok_or_else(unknown)?),
                (false, true) => None,
                _ => return Err(unknown()),
            };
            if chars.next().is_some() {
                return Err(unknown());
            }
            Ok(Decoded::Purge(PurgeRecord {
                request,
                object,
                blob,
                replicas: replicas.into_iter().map(ReplicaId).collect(),
                bytes,
                attempted_at_unix,
                purged_at_unix,
            }))
        }
        "restore" => {
            let restored_at_unix = number64(&mut chars).ok_or_else(unknown)?;
            let restorable_until_unix = number64(&mut chars).ok_or_else(unknown)?;
            if chars.next().is_some() {
                return Err(unknown());
            }
            Ok(Decoded::Restore(RestoreRecord {
                request,
                object,
                restored_at_unix,
                restorable_until_unix,
            }))
        }
        _ => Err(unknown()),
    }
}

/// Append one length-prefixed field.
fn push(field: &mut String, value: &str) {
    field.push_str(&value.chars().count().to_string());
    field.push('/');
    field.push_str(value);
}

/// Append a list as a count followed by that many fields.
fn push_list<T>(payload: &mut String, values: &[T], text: impl Fn(&T) -> String) {
    push(payload, &values.len().to_string());
    for value in values {
        push(payload, &text(value));
    }
}

/// Read one length-prefixed field, or `None` when the payload has run out, a field
/// header holds something other than a length, or the payload was cut short of the
/// length it declared. A truncated record must never decode as a shorter identifier:
/// it would attribute a deletion to a blob nobody named.
fn take<'a>(chars: &mut std::str::Chars<'a>) -> Option<String> {
    let mut digits = String::new();
    loop {
        match chars.next()? {
            '/' => break,
            digit if digit.is_ascii_digit() => digits.push(digit),
            _ => return None,
        }
    }
    let length = digits.parse::<usize>().ok()?;
    let value: String = chars.by_ref().take(length).collect();
    if value.chars().count() != length {
        return None;
    }
    Some(value)
}

/// Read a count followed by that many fields.
fn take_list(chars: &mut std::str::Chars<'_>) -> Option<Vec<String>> {
    let count = number(chars)?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(take(chars)?);
    }
    Some(values)
}

/// Read a field that must hold a decimal number.
fn number(chars: &mut std::str::Chars<'_>) -> Option<usize> {
    number_value(&take(chars)?)
}

/// Read a field that must hold a decimal instant or size.
fn number64(chars: &mut std::str::Chars<'_>) -> Option<u64> {
    number64_value(&take(chars)?)
}

fn number64_value(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

fn number_value(text: &str) -> Option<usize> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<usize>().ok()
}

#[cfg(test)]
mod tests {
    use archive_core::ObjectId;
    use storage_model::{BlobId, ReplicaId};

    use super::{
        Decoded, PurgeRecord, ReleaseRecord, RestoreRecord, begin, decode, encode_purge,
        encode_release, encode_restore, push,
    };
    use crate::{DeletionOrigin, Permission, RequestId};

    fn request() -> RequestId {
        RequestId::new("req-1").expect("test request id")
    }

    fn object() -> ObjectId {
        ObjectId::new("holiday").expect("test object id")
    }

    fn release() -> ReleaseRecord {
        ReleaseRecord {
            request: request(),
            object: object(),
            origin: DeletionOrigin::UserRequest,
            requested_at_unix: 1_700_000_000,
            restorable_until_unix: 1_700_008_640,
            permission: Permission::Unrequired { blobs: 2 },
            blobs: vec![BlobId("blob-a".into()), BlobId("blob-b".into())],
        }
    }

    fn step(completed: bool) -> PurgeRecord {
        PurgeRecord {
            request: request(),
            object: object(),
            blob: BlobId("blob-a".into()),
            replicas: vec![ReplicaId("one:blob-a".into())],
            bytes: 4096,
            attempted_at_unix: 1_700_008_700,
            purged_at_unix: completed.then_some(1_700_008_701),
        }
    }

    #[test]
    fn every_record_kind_round_trips_through_the_journal_field() {
        let original = release();
        let Decoded::Release(decoded) =
            decode("event-1", &encode_release(&original)).expect("decode release")
        else {
            panic!("a release payload must decode as a release");
        };
        assert_eq!(decoded, original);

        for completed in [false, true] {
            let step = step(completed);
            let decoded = match decode("event-2", &encode_purge(&step)).expect("decode purge") {
                Decoded::Purge(decoded) => decoded,
                _ => panic!("a purge payload must decode as a purge step"),
            };
            assert_eq!(decoded, step, "completed: {completed}");
        }

        let restore = RestoreRecord {
            request: request(),
            object: object(),
            restored_at_unix: 1_700_004_000,
            restorable_until_unix: 1_700_008_640,
        };
        let Decoded::Restore(decoded_restore) =
            decode("event-3", &encode_restore(&restore)).expect("decode restore")
        else {
            panic!("a restore payload must decode as a restore");
        };
        assert_eq!(decoded_restore, restore);
    }

    #[test]
    fn a_lapsed_sharing_decision_is_recorded_with_its_counts() {
        let original = ReleaseRecord {
            permission: Permission::LapsedSharing {
                blobs: 4,
                shared: 2,
            },
            blobs: vec![BlobId("blob-a".into())],
            ..release()
        };
        let Decoded::Release(decoded) =
            decode("event-1", &encode_release(&original)).expect("decode shared release")
        else {
            panic!("a release payload must decode as a release");
        };
        assert_eq!(decoded, original);
    }

    /// The journal stores one free-form string and the identifiers inside it are not
    /// constrained: `BlobId` and `ReplicaId` are public `String`s. A
    /// separator-based encoding would turn a blob named `9/ten` into extra fields and
    /// invent a deletion of a blob nobody released.
    #[test]
    fn an_identifier_holding_every_framing_character_round_trips() {
        let mut hostile = release();
        hostile.blobs = vec![
            BlobId("9/ten".into()),
            BlobId("0/never".into()),
            BlobId("\t\n\r/:0".into()),
            BlobId(String::new()),
            BlobId("unicode \u{2705} complete".into()),
        ];
        let encoded = encode_release(&hostile);
        let decoded = match decode("event-1", &encoded).expect("decode hostile") {
            Decoded::Release(decoded) => decoded,
            _ => panic!("a release payload must decode as a release"),
        };
        assert_eq!(decoded, hostile);

        let mut hostile_step = step(true);
        hostile_step.replicas = vec![ReplicaId("0/1\ttwo".into()), ReplicaId(String::new())];
        let decoded =
            match decode("event-2", &encode_purge(&hostile_step)).expect("decode hostile step") {
                Decoded::Purge(decoded) => decoded,
                _ => panic!("a purge payload must decode as a purge step"),
            };
        assert_eq!(decoded, hostile_step);
    }

    #[test]
    fn a_payload_that_does_not_decode_is_refused_not_guessed() {
        let good = encode_release(&release());
        let mut garbage = vec![
            String::new(),
            "not-a-janitor-record".to_string(),
            // A layout version this module has never written.
            good.replacen("1/1", "1/2", 1),
            // A record kind this module has never written.
            good.replacen("7/release", "5/erase", 1),
            // One field more than the layout has room for.
            format!("{good}2/xy"),
            // Truncated inside the last field, which must not decode as a shorter
            // identifier.
            good[..good.len() - 4].to_string(),
        ];

        // A completion record that cannot say when the bytes went.
        let mut proven_without_instant = begin("purged", &request());
        push(&mut proven_without_instant, &object().to_string());
        push(&mut proven_without_instant, "blob-a");
        push(&mut proven_without_instant, "1");
        push(&mut proven_without_instant, "one:blob-a");
        push(&mut proven_without_instant, "4096");
        push(&mut proven_without_instant, "1700008700");
        push(&mut proven_without_instant, "");
        garbage.push(proven_without_instant);

        // An attempt record that already claims the bytes are gone, which would let a
        // replay skip a delete it never proved.
        let mut lying_attempt = begin("purge-attempt", &request());
        push(&mut lying_attempt, &object().to_string());
        push(&mut lying_attempt, "blob-a");
        push(&mut lying_attempt, "1");
        push(&mut lying_attempt, "one:blob-a");
        push(&mut lying_attempt, "4096");
        push(&mut lying_attempt, "1700008700");
        push(&mut lying_attempt, "1700008701");
        garbage.push(lying_attempt);

        // A release whose blob list is shorter than the count it declares.
        let mut short_blobs = begin("release", &request());
        push(&mut short_blobs, &object().to_string());
        push(&mut short_blobs, DeletionOrigin::UserRequest.as_str());
        push(&mut short_blobs, "1700000000");
        push(&mut short_blobs, "1700008640");
        push(&mut short_blobs, "unrequired");
        push(&mut short_blobs, "2");
        push(&mut short_blobs, "2");
        push(&mut short_blobs, "blob-a");
        garbage.push(short_blobs);

        for payload in &garbage {
            assert!(
                decode("event-1", payload).is_err(),
                "must refuse {payload:?}"
            );
        }
        assert!(decode("event-1", &good).is_ok(), "the honest payload broke");
        assert!(
            decode("event-2", &encode_purge(&step(true))).is_ok(),
            "the honest purge step broke"
        );
    }

    #[test]
    fn a_record_carries_the_request_it_belongs_to_rather_than_its_file_name() {
        // The ledger attributes a record by its payload, so a moved or renamed file
        // cannot attach one object's deletion to another.
        let Decoded::Release(decoded) =
            decode("event-1", &encode_release(&release())).expect("decode")
        else {
            panic!("a release payload must decode as a release");
        };
        assert_eq!(decoded.request, request());
        assert_eq!(decoded.object, object());
    }
}
