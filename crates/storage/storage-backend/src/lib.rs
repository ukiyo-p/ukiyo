//! Blob operations every storage adapter must provide.
//!
//! This trait is the whole adapter surface: placement, policy and replica
//! accounting stay outside the backend (ADR-0002). Blobs are immutable, so
//! `put` creates and never overwrites. Reading a payload back and finding it
//! changed is reported as a verification result rather than an error, which
//! lets the resilience layer record `VerificationStatus::Failed` without
//! treating corruption as an I/O failure.

use std::fmt;

use storage_model::BlobId;

/// What a backend guarantees about its own writes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BackendCapabilities {
    /// Payloads accepted by `put` and `sync` are still readable from a backend
    /// instance opened afterwards. Backends that only hold data in memory leave
    /// this false, and callers must not count their replicas as durable.
    pub durable_reopen: bool,
}

/// Outcome of reading a stored blob back and comparing it with the expected
/// payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationOutcome {
    Matched,
    Mismatched,
}

/// One entry of a [`BlobBackend::list`] result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredBlob {
    pub blob: BlobId,
    pub size_bytes: u64,
}

/// Why a backend operation could not be completed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BackendError {
    NotFound { blob: BlobId },
    AlreadyExists { blob: BlobId },
    Unavailable { reason: String },
}

impl fmt::Display for BackendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { blob } => write!(formatter, "blob {} is not stored", blob.0),
            Self::AlreadyExists { blob } => {
                write!(formatter, "blob {} is already stored", blob.0)
            }
            Self::Unavailable { reason } => write!(formatter, "backend unavailable: {reason}"),
        }
    }
}

impl std::error::Error for BackendError {}

pub trait BlobBackend {
    /// Store `bytes` under `blob`. Storing an identifier that already holds a
    /// payload fails with [`BackendError::AlreadyExists`] instead of
    /// overwriting it.
    fn put(&mut self, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError>;

    /// Read a stored payload back in full.
    fn get(&self, blob: &BlobId) -> Result<Vec<u8>, BackendError>;

    /// Read a stored payload back and compare it with `expected`, without
    /// returning the bytes. A differing payload is
    /// [`VerificationOutcome::Mismatched`]; only a missing blob or a failed read
    /// is an error.
    fn verify(&self, blob: &BlobId, expected: &[u8]) -> Result<VerificationOutcome, BackendError>;

    /// Durability barrier for one blob: once it returns, the payload is
    /// guaranteed to survive a reopen when
    /// [`BackendCapabilities::durable_reopen`] is set.
    fn sync(&mut self, blob: &BlobId) -> Result<(), BackendError>;

    /// Remove a blob. Deleting an absent blob succeeds, so cleanup stays
    /// replayable after an interrupted migration.
    fn delete(&mut self, blob: &BlobId) -> Result<(), BackendError>;

    /// List stored blobs in ascending identifier order, each with its size.
    fn list(&self) -> Result<Vec<StoredBlob>, BackendError>;

    /// What this backend guarantees about its writes.
    fn capabilities(&self) -> BackendCapabilities;
}
