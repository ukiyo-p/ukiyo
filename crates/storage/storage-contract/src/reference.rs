//! An in-memory backend that satisfies the contract by construction.
//!
//! It exists so the conformance suite can be checked against a known-good
//! implementation, and so a new adapter has something to compare against. It is
//! deliberately not the fault and latency simulator: it never fails on demand,
//! never delays, and never keeps data across instances.

use std::collections::BTreeMap;

use storage_backend::{
    BackendCapabilities, BackendError, BlobBackend, StoredBlob, VerificationOutcome,
};
use storage_model::BlobId;

#[derive(Clone, Debug, Default)]
pub struct InMemoryBackend {
    payloads: BTreeMap<String, Vec<u8>>,
}

impl InMemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl BlobBackend for InMemoryBackend {
    fn put(&mut self, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError> {
        if self.payloads.contains_key(&blob.0) {
            return Err(BackendError::AlreadyExists { blob: blob.clone() });
        }
        self.payloads.insert(blob.0.clone(), bytes.to_vec());
        Ok(())
    }

    fn get(&self, blob: &BlobId) -> Result<Vec<u8>, BackendError> {
        self.payloads
            .get(&blob.0)
            .cloned()
            .ok_or_else(|| BackendError::NotFound { blob: blob.clone() })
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
        if self.payloads.contains_key(&blob.0) {
            Ok(())
        } else {
            Err(BackendError::NotFound { blob: blob.clone() })
        }
    }

    fn delete(&mut self, blob: &BlobId) -> Result<(), BackendError> {
        self.payloads.remove(&blob.0);
        Ok(())
    }

    fn list(&self) -> Result<Vec<StoredBlob>, BackendError> {
        Ok(self
            .payloads
            .iter()
            .map(|(key, payload)| StoredBlob {
                blob: BlobId(key.clone()),
                size_bytes: payload.len() as u64,
            })
            .collect())
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            durable_reopen: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BackendError, BlobBackend, InMemoryBackend};
    use storage_model::BlobId;

    #[test]
    fn overwriting_a_stored_blob_is_refused() {
        let mut backend = InMemoryBackend::new();
        let blob = BlobId("blob-1".into());
        backend.put(&blob, b"first").unwrap();
        assert_eq!(
            backend.put(&blob, b"second"),
            Err(BackendError::AlreadyExists { blob: blob.clone() })
        );
        assert_eq!(backend.get(&blob).unwrap(), b"first".to_vec());
    }

    #[test]
    fn deleting_an_absent_blob_succeeds() {
        let mut backend = InMemoryBackend::new();
        assert_eq!(backend.delete(&BlobId("never-stored".into())), Ok(()));
    }
}
