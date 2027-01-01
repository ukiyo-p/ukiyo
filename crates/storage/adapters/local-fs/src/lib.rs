//! Local filesystem blob backend.
//!
//! Payloads are ordinary files under one root directory, so an operator can
//! inspect a replica without a tool and a resource can be a disk, a directory or
//! a mounted share. The layout is:
//!
//! ```text
//! <root>/blobs/<encoded>.blob           a published payload
//! <root>/blobs/<encoded>.<pid>.<n>.tmp  an in-flight write
//! ```
//!
//! `<encoded>` is the blob identifier with every byte outside `[0-9a-z_-]`
//! written as `%XX`. The encoding is reversible, so `list` reports the
//! identifier a payload was stored under, and it can never produce a path
//! separator, an empty name, or a `.` or `..` component: an identifier addresses
//! one file inside `blobs/` and nothing else. Uppercase letters are escaped too,
//! which keeps two identifiers that differ only by case apart on a
//! case-insensitive filesystem. A file is reported by `list` only when its name
//! ends in `.blob` and its stem decodes, so a temporary file left behind by an
//! interrupted write is inert — it is neither readable as a blob nor listed.
//!
//! # Atomicity
//!
//! `put` writes the whole payload to a uniquely named temporary file, flushes it
//! to stable storage, and publishes it by hard-linking it to its final name. A
//! hard link fails when the name is taken, so the create-only rule holds even
//! when two writers race for the same identifier: exactly one publish succeeds
//! and the loser reports [`BackendError::AlreadyExists`], leaving the winner's
//! payload untouched. A reader therefore sees either no file or a complete one,
//! never a partially written payload. Publishing this way also means a symlink
//! planted at the payload path is refused instead of written through. It does
//! require a filesystem that supports hard links inside one directory, which
//! every local filesystem does.
//!
//! # Durability
//!
//! [`LocalFsBackend::sync`] is the strict barrier: it flushes the payload and
//! then the directory entry, and reports either failure. `put` flushes the
//! payload before publishing it, so no reader can reach a torn file, and then
//! attempts the same directory flush without letting it fail the write — at that
//! point the blob is published and readable, and reporting a failure for it
//! would leave a stored payload behind an error that a retry would answer with
//! `AlreadyExists`. The directory flush strengthens what survives a machine
//! crash, not what [`BackendCapabilities::durable_reopen`] promises, which is
//! survival across reopening the backend. `delete` flushes the directory and
//! does report a failure, because a removal it refused is replayed as a removal
//! that succeeds. On unix the directory is flushed with `fsync`; a platform that
//! cannot open a directory for syncing keeps the payload flush alone.
//!
//! # Error mapping
//!
//! A blob that is not stored is [`BackendError::NotFound`], a name that is taken
//! is [`BackendError::AlreadyExists`], and every other I/O failure — a read-only
//! mount, a full disk, a path that is not a file — is
//! [`BackendError::Unavailable`] naming the operation and the OS error. An
//! identifier that is empty or too long to become a filename is refused as
//! `Unavailable` rather than truncated, hashed or written somewhere else.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use storage_backend::{
    BackendCapabilities, BackendError, BlobBackend, StoredBlob, VerificationOutcome,
};
use storage_model::BlobId;

/// Directory under the root that holds payloads and in-flight writes. The
/// adapter writes nothing anywhere else, so the rest of the root is free for
/// whatever a resource needs next to its blobs.
const BLOB_DIR: &str = "blobs";

/// Suffix of a published payload, and the only suffix `list` reports.
const PAYLOAD_SUFFIX: &str = ".blob";

/// Suffix of an in-flight write, which no read path accepts.
const TEMPORARY_SUFFIX: &str = ".tmp";

/// Longest encoded identifier accepted, which leaves room for both suffixes and
/// the process id and counter inside the 255-byte filename limit.
const MAX_ENCODED_IDENTIFIER: usize = 180;

/// Numbers temporary files within this process, so two backend instances over
/// the same root cannot choose the same name.
static TEMPORARY_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A [`BlobBackend`] storing payloads as files under one root directory.
///
/// A handle is just a root: two handles over the same root see each other's
/// writes, which is what the conformance reopen rule checks.
#[derive(Clone, Debug)]
pub struct LocalFsBackend {
    root: PathBuf,
}

impl LocalFsBackend {
    /// Open a backend over `root`. Nothing is created and nothing is read, so an
    /// unusable root surfaces as [`BackendError::Unavailable`] from the operation
    /// that hit it rather than from opening.
    pub fn open(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// The directory this backend stores under.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_dir(&self) -> PathBuf {
        self.root.join(BLOB_DIR)
    }

    /// The encoded filename stem of `blob`, shared by its published payload and
    /// its temporary write.
    fn file_stem(&self, blob: &BlobId) -> Result<String, BackendError> {
        encode_identifier(&blob.0).ok_or_else(|| BackendError::Unavailable {
            reason: format!(
                "blob identifier of {} bytes is empty or encodes to more than \
                 {MAX_ENCODED_IDENTIFIER} bytes, so it cannot become a filename",
                blob.0.len()
            ),
        })
    }

    fn blob_path(&self, blob: &BlobId) -> Result<PathBuf, BackendError> {
        Ok(self
            .blob_dir()
            .join(format!("{}{PAYLOAD_SUFFIX}", self.file_stem(blob)?)))
    }

    fn temporary_path(&self, blob: &BlobId) -> Result<PathBuf, BackendError> {
        let sequence = TEMPORARY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        Ok(self.blob_dir().join(format!(
            "{}.{}.{sequence}{TEMPORARY_SUFFIX}",
            self.file_stem(blob)?,
            std::process::id()
        )))
    }

    fn unavailable(&self, operation: &str, error: io::Error) -> BackendError {
        BackendError::Unavailable {
            reason: format!("cannot {operation} under {}: {error}", self.root.display()),
        }
    }

    /// An I/O failure on a blob's own file: absent is `NotFound`, anything else
    /// is a resource that could not serve the operation.
    fn missing(&self, blob: &BlobId, operation: &str, error: io::Error) -> BackendError {
        if error.kind() == io::ErrorKind::NotFound {
            BackendError::NotFound { blob: blob.clone() }
        } else {
            self.unavailable(operation, error)
        }
    }

    /// Flush a directory so a name published or removed in it survives a machine
    /// crash. Windows cannot open a directory as a file; the payload flush alone
    /// is what `durable_reopen` rests on, so the barrier is unix-only.
    #[cfg(unix)]
    fn sync_directory(path: &Path) -> io::Result<()> {
        // Prevent path traversal attacks by rejecting paths containing '..'.
        if path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid input: {}", path.display()),
            ));
        }
        File::open(path)?.sync_all()
    }

    #[cfg(not(unix))]
    fn sync_directory(path: &Path) -> io::Result<()> {
        // Prevent path traversal attacks by rejecting paths containing '..'.
        if path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid input: {}", path.display()),
            ));
        }
        Ok(())
    }
}

impl BlobBackend for LocalFsBackend {
    fn put(&mut self, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError> {
        let blob_path = self.blob_path(blob)?;
        let temporary = self.temporary_path(blob)?;
        let blob_dir = self.blob_dir();
        fs::create_dir_all(&blob_dir)
            .map_err(|error| self.unavailable("create the blob directory", error))?;
        // Refuse early. The hard link below is what enforces create-only, but
        // there is no reason to write and flush a payload that cannot publish.
        if blob_path.exists() {
            return Err(BackendError::AlreadyExists { blob: blob.clone() });
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| self.unavailable("create a temporary file", error))?;
        let flushed = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(error) = flushed {
            let _ = fs::remove_file(&temporary);
            return Err(self.unavailable("write the payload", error));
        }
        drop(file);

        if let Err(error) = fs::hard_link(&temporary, &blob_path) {
            let _ = fs::remove_file(&temporary);
            return Err(if error.kind() == io::ErrorKind::AlreadyExists {
                BackendError::AlreadyExists { blob: blob.clone() }
            } else {
                self.unavailable("publish the payload", error)
            });
        }

        // The payload is published and readable now, so neither a leftover
        // temporary file — no read path accepts its suffix — nor a refused
        // directory flush may turn a stored blob into a failed write.
        let _ = fs::remove_file(&temporary);
        let _ = Self::sync_directory(&blob_dir);
        Ok(())
    }

    fn get(&self, blob: &BlobId) -> Result<Vec<u8>, BackendError> {
        let blob_path = self.blob_path(blob)?;
        fs::read(&blob_path).map_err(|error| self.missing(blob, "read the payload", error))
    }

    fn verify(&self, blob: &BlobId, expected: &[u8]) -> Result<VerificationOutcome, BackendError> {
        let outcome = if self.get(blob)? == expected {
            VerificationOutcome::Matched
        } else {
            VerificationOutcome::Mismatched
        };
        Ok(outcome)
    }

    fn sync(&mut self, blob: &BlobId) -> Result<(), BackendError> {
        let blob_path = self.blob_path(blob)?;
        let file = File::open(&blob_path)
            .map_err(|error| self.missing(blob, "open the payload", error))?;
        file.sync_all()
            .map_err(|error| self.unavailable("flush the payload", error))?;
        Self::sync_directory(&self.blob_dir())
            .map_err(|error| self.unavailable("flush the blob directory", error))
    }

    fn delete(&mut self, blob: &BlobId) -> Result<(), BackendError> {
        let blob_path = self.blob_path(blob)?;
        match fs::remove_file(&blob_path) {
            Ok(()) => Self::sync_directory(&self.blob_dir())
                .map_err(|error| self.unavailable("flush the blob directory", error)),
            // Cleanup replays after an interrupted migration, so removing a blob
            // that is already gone succeeds.
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(self.unavailable("delete the payload", error)),
        }
    }

    fn list(&self) -> Result<Vec<StoredBlob>, BackendError> {
        let entries = match fs::read_dir(self.blob_dir()) {
            Ok(entries) => entries,
            // Nothing was ever stored here, which is not a failure.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(self.unavailable("read the blob directory", error)),
        };
        let mut stored = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|error| self.unavailable("read the blob directory", error))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(stem) = name.strip_suffix(PAYLOAD_SUFFIX) else {
                continue;
            };
            let Some(identifier) = decode_identifier(stem) else {
                continue;
            };
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                // Deleted between listing the directory and stat'ing the entry.
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(self.unavailable("stat a stored blob", error)),
            };
            if !metadata.is_file() {
                continue;
            }
            stored.push(StoredBlob {
                blob: BlobId(identifier),
                size_bytes: metadata.len(),
            });
        }
        stored.sort_unstable_by(|left, right| left.blob.cmp(&right.blob));
        Ok(stored)
    }

    fn capabilities(&self) -> BackendCapabilities {
        // Payloads are fsynced before they are published and the published name
        // is on disk, so a handle opened afterwards reads them back.
        BackendCapabilities {
            durable_reopen: true,
        }
    }
}

/// Encode an identifier into a single filename component: every byte outside
/// `[0-9a-z_-]` becomes `%XX`. `None` means the identifier cannot be a filename
/// here — it is empty, or it encodes to more than [`MAX_ENCODED_IDENTIFIER`]
/// bytes.
fn encode_identifier(identifier: &str) -> Option<String> {
    if identifier.is_empty() || identifier.len() > MAX_ENCODED_IDENTIFIER {
        return None;
    }
    let mut encoded = String::with_capacity(identifier.len());
    for byte in identifier.as_bytes() {
        match byte {
            b'0'..=b'9' | b'a'..=b'z' | b'-' | b'_' => encoded.push(*byte as char),
            _ => {
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    if encoded.len() > MAX_ENCODED_IDENTIFIER {
        return None;
    }
    Some(encoded)
}

/// Reverse [`encode_identifier`]. `None` means the name is not an encoding this
/// adapter could have written, so a file placed in the blob directory by
/// anything else is skipped by [`BlobBackend::list`] instead of being reported
/// as a blob.
///
/// Only a name this adapter could have written decodes: the identifier the
/// bytes yield is re-encoded and compared with the input, so a literal byte the
/// encoder escapes (an uppercase letter, a `.`, a space) or a lowercase percent
/// escape is rejected instead of reported. Without that comparison a file placed
/// in the blob directory by anything else would be listed as a blob the adapter
/// can never read back ([`BlobBackend::get`] encodes the identifier again and
/// looks for a different name). Comparing the round trip keeps the two functions
/// exact inverses without restating the encoder's character set.
fn decode_identifier(encoded: &str) -> Option<String> {
    if encoded.is_empty() {
        return None;
    }
    let bytes = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            decoded.push(bytes[index]);
            index += 1;
            continue;
        }
        let high = hex_value(*bytes.get(index + 1)?)?;
        let low = hex_value(*bytes.get(index + 2)?)?;
        decoded.push(high << 4 | low);
        index += 3;
    }
    let identifier = String::from_utf8(decoded).ok()?;
    if encode_identifier(&identifier)? != encoded {
        return None;
    }
    Some(identifier)
}

/// The value of one uppercase hexadecimal digit, as [`encode_identifier`] emits.
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{LocalFsBackend, MAX_ENCODED_IDENTIFIER, decode_identifier, encode_identifier};
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use storage_backend::{BackendError, BlobBackend, StoredBlob, VerificationOutcome};
    use storage_model::BlobId;

    static ROOT_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    /// A root of its own per test, so no test sees another's blobs.
    fn root(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = ROOT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ukiyo-local-fs-{name}-{nonce}-{sequence}"))
    }

    fn blob(identifier: &str) -> BlobId {
        BlobId(identifier.into())
    }

    /// Every name in the blob directory, published payloads and leftovers alike.
    fn names_on_disk(backend: &LocalFsBackend) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(backend.root().join("blobs"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn put_publishes_the_payload_under_the_documented_name() {
        let root = root("put");
        let mut backend = LocalFsBackend::open(root.clone());
        backend.put(&blob("media/photo"), b"payload").unwrap();

        assert_eq!(
            backend.get(&blob("media/photo")).unwrap(),
            b"payload".to_vec()
        );
        assert_eq!(
            backend.list().unwrap(),
            vec![StoredBlob {
                blob: blob("media/photo"),
                size_bytes: 7
            }]
        );
        assert_eq!(names_on_disk(&backend), vec!["media%2Fphoto.blob"]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_synced_payload_is_readable_from_a_reopened_backend() {
        let root = root("reopen");
        let mut backend = LocalFsBackend::open(root.clone());
        assert!(backend.capabilities().durable_reopen);
        backend.put(&blob("blob-1"), b"payload").unwrap();
        backend.sync(&blob("blob-1")).unwrap();
        drop(backend);

        let reopened = LocalFsBackend::open(root.clone());
        assert_eq!(reopened.get(&blob("blob-1")).unwrap(), b"payload".to_vec());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_second_put_is_refused_and_keeps_the_first_payload() {
        let root = root("immutable");
        let mut backend = LocalFsBackend::open(root.clone());
        backend.put(&blob("blob-1"), b"first").unwrap();

        assert_eq!(
            backend.put(&blob("blob-1"), b"second"),
            Err(BackendError::AlreadyExists {
                blob: blob("blob-1")
            })
        );
        assert_eq!(backend.get(&blob("blob-1")).unwrap(), b"first".to_vec());
        assert_eq!(names_on_disk(&backend), vec!["blob-1.blob"]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_unusable_blob_directory_reports_unavailable_and_stores_nothing() {
        let root = root("blocked");
        // A regular file where the blob directory has to be stands in for any
        // resource that cannot serve a write: a read-only mount, a full disk.
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("blobs"), b"not a directory").unwrap();
        let mut backend = LocalFsBackend::open(root.clone());

        match backend.put(&blob("blob-1"), b"payload") {
            Err(BackendError::Unavailable { reason }) => {
                assert!(
                    reason.contains("cannot create the blob directory"),
                    "{reason}"
                );
            }
            other => panic!("expected an unavailable backend, got {other:?}"),
        }
        // An unusable resource must not report the blob as merely absent: that
        // is what a caller reads as a missing replica rather than a down one.
        assert!(matches!(
            backend.get(&blob("blob-1")),
            Err(BackendError::Unavailable { .. })
        ));
        assert!(matches!(
            backend.list(),
            Err(BackendError::Unavailable { .. })
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_payload_that_is_not_a_file_reports_unavailable_rather_than_missing() {
        let root = root("unreadable");
        let mut backend = LocalFsBackend::open(root.clone());
        backend.put(&blob("blob-1"), b"payload").unwrap();
        fs::remove_file(root.join("blobs").join("blob-1.blob")).unwrap();
        fs::create_dir(root.join("blobs").join("blob-1.blob")).unwrap();

        assert!(matches!(
            backend.get(&blob("blob-1")),
            Err(BackendError::Unavailable { .. })
        ));
        assert!(matches!(
            backend.verify(&blob("blob-1"), b"payload"),
            Err(BackendError::Unavailable { .. })
        ));
        // A directory wearing a payload's name is not a stored blob.
        assert_eq!(backend.list().unwrap(), Vec::new());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_interrupted_write_leaves_a_temporary_file_no_read_path_accepts() {
        let root = root("torn");
        fs::create_dir_all(root.join("blobs")).unwrap();
        // Half of a payload, as an interrupted put would have left it.
        fs::write(root.join("blobs").join("blob-1.999999.0.tmp"), b"payl").unwrap();
        let mut backend = LocalFsBackend::open(root.clone());

        assert_eq!(
            backend.get(&blob("blob-1")),
            Err(BackendError::NotFound {
                blob: blob("blob-1")
            })
        );
        assert_eq!(backend.list().unwrap(), Vec::new());

        // The leftover does not block the retry, and the retry cleans up after
        // itself.
        backend.put(&blob("blob-1"), b"payload").unwrap();
        assert_eq!(backend.get(&blob("blob-1")).unwrap(), b"payload".to_vec());
        assert_eq!(
            names_on_disk(&backend),
            vec!["blob-1.999999.0.tmp", "blob-1.blob"]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn verify_reports_a_payload_damaged_behind_the_backend() {
        let root = root("corrupt");
        let mut backend = LocalFsBackend::open(root.clone());
        backend.put(&blob("blob-1"), b"payload").unwrap();
        // Silent damage: the bytes change without going through put.
        fs::write(root.join("blobs").join("blob-1.blob"), b"rotted!").unwrap();

        assert_eq!(
            backend.verify(&blob("blob-1"), b"payload").unwrap(),
            VerificationOutcome::Mismatched
        );
        assert_eq!(backend.get(&blob("blob-1")).unwrap(), b"rotted!".to_vec());
        assert_eq!(
            backend.verify(&blob("blob-1"), b"rotted!").unwrap(),
            VerificationOutcome::Matched
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn delete_removes_the_payload_file_and_replays() {
        let root = root("delete");
        let mut backend = LocalFsBackend::open(root.clone());
        backend.put(&blob("blob-1"), b"payload").unwrap();

        backend.delete(&blob("blob-1")).unwrap();
        assert!(!root.join("blobs").join("blob-1.blob").exists());
        assert_eq!(backend.delete(&blob("blob-1")), Ok(()));
        assert_eq!(backend.list().unwrap(), Vec::new());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn identifiers_cannot_address_anything_outside_the_blob_directory() {
        let root = root("traversal");
        let mut backend = LocalFsBackend::open(root.clone());
        let hostile = [
            "../../escape",
            "../escape",
            "..",
            ".",
            "/absolute",
            "a\\b",
            "%2e%2e",
            "nul\0inside",
            "sp ace",
        ];
        for identifier in hostile {
            let payload = format!("payload for {identifier:?}");
            backend.put(&blob(identifier), payload.as_bytes()).unwrap();
            assert_eq!(
                backend.get(&blob(identifier)).unwrap(),
                payload.as_bytes().to_vec(),
                "{identifier:?}"
            );
        }

        assert!(!root.join("escape").exists());
        assert!(!root.parent().unwrap().join("escape").exists());
        // Not above the root under a payload's name either.
        assert!(!root.parent().unwrap().join("escape.blob").exists());
        assert_eq!(backend.list().unwrap().len(), hostile.len());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn identifiers_a_filename_cannot_hold_are_refused() {
        let root = root("refused");
        let mut backend = LocalFsBackend::open(root.clone());
        let too_long = "a".repeat(MAX_ENCODED_IDENTIFIER + 1);
        let escapes_too_long = "/".repeat(MAX_ENCODED_IDENTIFIER);

        for identifier in ["", &too_long, &escapes_too_long] {
            match backend.put(&blob(identifier), b"payload") {
                Err(BackendError::Unavailable { reason }) => {
                    assert!(reason.contains("cannot become a filename"), "{reason}");
                }
                other => panic!("expected a refusal for {identifier:?}, got {other:?}"),
            }
            assert!(matches!(
                backend.get(&blob(identifier)),
                Err(BackendError::Unavailable { .. })
            ));
            assert!(matches!(
                backend.delete(&blob(identifier)),
                Err(BackendError::Unavailable { .. })
            ));
            assert!(matches!(
                backend.sync(&blob(identifier)),
                Err(BackendError::Unavailable { .. })
            ));
        }
        assert_eq!(backend.list().unwrap(), Vec::new());
        // A refused identifier is refused before anything is created, so the
        // root is still untouched.
        assert!(!root.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn encoding_round_trips_and_keeps_case_apart() {
        let identifiers = [
            "blob-1",
            "conformance-list-late",
            "../../escape",
            "%2e%2e",
            "sp ace",
            "nul\0inside",
            "ünïcode",
            &"a".repeat(MAX_ENCODED_IDENTIFIER),
        ];
        for identifier in identifiers {
            let encoded = encode_identifier(identifier).unwrap();
            assert!(!encoded.is_empty(), "{identifier:?}");
            assert!(!encoded.contains('/'), "{identifier:?}");
            assert!(encoded.len() <= MAX_ENCODED_IDENTIFIER, "{identifier:?}");
            assert_eq!(decode_identifier(&encoded).unwrap(), identifier);
        }

        // Uppercase is escaped, so identifiers that differ only by case stay
        // apart on a case-insensitive filesystem instead of sharing one file.
        assert_ne!(
            encode_identifier("Blob").unwrap().to_ascii_lowercase(),
            encode_identifier("blob").unwrap().to_ascii_lowercase()
        );
        assert_eq!(encode_identifier(""), None);
        assert_eq!(decode_identifier(""), None);
        assert_eq!(decode_identifier("blob%2"), None);
        assert_eq!(decode_identifier("blob%zz"), None);
    }

    /// A name this adapter could not have written decodes to nothing, so
    /// `list` never reports a file it holds no blob for.
    #[test]
    fn decoding_refuses_a_name_the_adapter_could_not_have_written() {
        // Uppercase is escaped by the encoder, so a literal one cannot be ours.
        assert_eq!(decode_identifier("Blob"), None);
        // Neither can a separator, a space, or a dot in a literal position.
        assert_eq!(decode_identifier("a/b"), None);
        assert_eq!(decode_identifier("a b"), None);
        assert_eq!(decode_identifier("a.b"), None);
        // A percent escape is uppercase hexadecimal; the encoder never emits the
        // lowercase form, which decodes to the same identifier.
        assert_eq!(decode_identifier("blob%2f"), None);
        // The escaped name for the same identifier is still the adapter's own.
        assert_eq!(decode_identifier("%42lob").unwrap(), "Blob");
    }

    #[test]
    fn a_file_the_adapter_did_not_write_is_not_listed_as_a_blob() {
        let root = root("stray");
        let mut backend = LocalFsBackend::open(root.clone());
        backend.put(&blob("real"), b"payload").unwrap();
        // A stored file whose stem cannot be an encoding this adapter produced.
        fs::write(root.join("blobs").join("Stray.blob"), b"not ours").unwrap();
        fs::write(root.join("blobs").join("has space.blob"), b"not ours").unwrap();

        assert_eq!(
            backend.list().unwrap(),
            vec![StoredBlob {
                blob: blob("real"),
                size_bytes: 7
            }],
            "a file the adapter could not have written must not be listed as a blob"
        );
        // And the identifier it would have decoded to is not readable, so
        // listing and reading agree.
        assert!(matches!(
            backend.get(&blob("Stray")),
            Err(BackendError::NotFound { .. })
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_puts_of_one_blob_admit_exactly_one_writer() {
        let root = root("race");
        let writers = 8;
        let outcomes: Vec<Result<(), BackendError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..writers)
                .map(|index| {
                    let root = root.clone();
                    scope.spawn(move || {
                        let mut backend = LocalFsBackend::open(root);
                        backend.put(&blob("blob-1"), format!("writer {index}").as_bytes())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });

        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, Err(BackendError::AlreadyExists { .. })))
                .count(),
            writers - 1,
            "{outcomes:?}"
        );
        let backend = LocalFsBackend::open(root.clone());
        let stored = String::from_utf8(backend.get(&blob("blob-1")).unwrap()).unwrap();
        // One writer's payload in full, never a mix of two.
        assert!(stored.starts_with("writer "), "{stored}");
        assert_eq!(backend.list().unwrap().len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn concurrent_puts_of_distinct_blobs_all_land() {
        let root = root("parallel");
        let writers = 8;
        std::thread::scope(|scope| {
            for index in 0..writers {
                let root = root.clone();
                scope.spawn(move || {
                    let mut backend = LocalFsBackend::open(root);
                    backend
                        .put(
                            &blob(&format!("blob-{index}")),
                            format!("payload {index}").as_bytes(),
                        )
                        .unwrap();
                });
            }
        });

        let backend = LocalFsBackend::open(root.clone());
        let listed = backend.list().unwrap();
        assert_eq!(listed.len(), writers);
        for index in 0..writers {
            assert_eq!(
                backend.get(&blob(&format!("blob-{index}"))).unwrap(),
                format!("payload {index}").as_bytes()
            );
        }
        // Every temporary file was removed with the write that created it.
        assert_eq!(names_on_disk(&backend).len(), writers);
        fs::remove_dir_all(&root).unwrap();
    }
}
