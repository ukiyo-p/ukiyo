//! S3-compatible blob backend — the archive's first production provider.
//!
//! ADR-0006 (`docs/decisions/ADR-0006-s3-compatible-provider.md`) settles the
//! first provider as an S3-compatible object store and says plainly that the
//! local filesystem and simulated backends are development and test adapters
//! that do not count as it. This crate is that provider: payloads are objects in
//! one bucket, addressed by `PUT`/`GET`/`HEAD`/`DELETE` over HTTP, so a replica
//! lives in a different failure domain from the machine that plans the copy.
//!
//! The wire protocol, request signing and XML response parsing are all done by
//! `rust-s3`, which signs with `hmac` and `sha2`. Nothing here implements
//! signing, hashing or an HTTP client (PRD Security: "no custom cryptography").
//!
//! # Layout
//!
//! A blob is stored under `{prefix}/{identifier}`, where `prefix` is configured
//! and `identifier` is the [`BlobId`] verbatim. Keys are used literally rather
//! than escaped: an S3 key is a plain string, so `list` reports exactly the
//! identifier a payload was stored under, and a bucket prefix — not an encoding —
//! is what separates this backend's keys from anything else sharing the bucket.
//! `list` therefore only reports keys under `prefix/` and never a key outside it.
//!
//! Identifiers that a key cannot hold safely are refused as
//! [`BackendError::Unavailable`] rather than rewritten: an empty one, one longer
//! than the 1024-byte key limit once the prefix is added, one containing a
//! control character, or one with a `.` or `..` segment. The last rule is not
//! paranoia about relative paths — an object store treats `..` as an ordinary
//! character, but the HTTP layer and intermediate proxies normalise dot segments
//! out of a request path, so such an identifier would be signed for one key and
//! stored under another, or land outside the prefix entirely.
//!
//! # Create-only
//!
//! `put` enforces the create-only rule in three steps, because providers differ
//! in how much of it they will do for the client:
//!
//! 1. `HEAD` the key. A payload is already there, so report
//!    [`BackendError::AlreadyExists`] without sending a byte anyone could lose.
//! 2. `PUT` with `If-None-Match: *`. A provider that honours conditional writes
//!    answers `412` for a racing create, which is the strong guarantee, and the
//!    payload never reaches the store.
//! 3. Read the payload back and compare it with what was sent. `If-None-Match`
//!    is not universally honoured, and a provider that ignores it answers `200`
//!    for an overwrite just as it does for a create, so the adapter cannot tell
//!    the two apart from the response alone. If the bytes stored are not the
//!    bytes this call sent, the result is [`BackendError::AlreadyExists`]: the
//!    blob holds someone else's payload and the caller is told so instead of
//!    being told a copy exists that does not. A verification read that comes
//!    back `404` is `Unavailable`, never success, because a store that
//!    acknowledges a write and then denies having it cannot be counted as a
//!    replica.
//!
//! The read-back costs one GET per create. It catches a provider that answers a
//! create with someone else's bytes, but it does **not** make the rule hold on a
//! provider that ignores `If-None-Match`: two racing writers can each write and
//! read back their own bytes and both get `Ok`, and the first payload is lost.
//! Create-only is therefore a property of the provider, and
//! [`S3Backend::connect`] checks it: it writes a throwaway key under
//! `{prefix}/.probe/` with `If-None-Match: *` twice and refuses to connect unless the second write
//! is answered `412`. That shows the provider enforces the header on sequential
//! writes; it does not show the check is atomic under a race.
//!
//! # Durability
//!
//! An object store exposes no flush. A `2xx` answer to a `PUT` is the provider's
//! own commit point, so [`BlobBackend::sync`] confirms that commit by re-reading
//! the object's metadata and reports [`BackendError::NotFound`] for a blob the
//! store does not have. Whether synced writes survive a reopen is a property of
//! each provider that cannot be probed at connect time, so
//! [`S3Config::durable_reopen`] is `false` unless the configuration says
//! otherwise, and `capabilities` reports exactly that value.
//!
//! # Error mapping and credential safety
//!
//! Absent blob: [`BackendError::NotFound`]. Name taken:
//! [`BackendError::AlreadyExists`]. Anything else — a connection refused, a
//! timeout, a rejected signature, a missing bucket (`NoSuchBucket`), a
//! server-side failure — is [`BackendError::Unavailable`] naming the operation,
//! the backend name and bucket, and the HTTP status, with a trimmed fragment of
//! the provider's message where that is safe.
//! `401` and `403` carry no message fragment at all: providers quote the access
//! key id in that response body, and a reason string ends up in operational
//! records, so credentials never go into one.
//!
//! # Limits
//!
//! - One `PUT` per payload, so a payload must fit a single request (5 GiB on AWS
//!   S3). Multipart upload is not implemented; a payload too large for one
//!   request fails rather than being split.
//! - Read-after-write is assumed strong for newly created objects and is
//!   checked on every create (see *Create-only*). A provider with eventually
//!   consistent overwrites would surface here as `Unavailable` rather than
//!   silently reorder writes.
//! - Every create is one `HEAD`, one `PUT` and one `GET`, and `list` walks the
//!   whole prefix a page at a time. On a metered provider that is request cost,
//!   and a payload is egress the moment it is read back for verification.
//! - `list` needs the provider to report `Size` for every object, as AWS S3 and
//!   SeaweedFS do. A provider that omits it fails the listing rather than
//!   reporting a size the archive would trust.

use std::env::VarError;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use http::HeaderValue;
use http::header::IF_NONE_MATCH;
use s3::bucket::Bucket;
use s3::creds::Credentials;
use s3::error::S3Error;
use s3::region::Region;
use storage_backend::{
    BackendCapabilities, BackendError, BlobBackend, StoredBlob, VerificationOutcome,
};
use storage_model::BlobId;

/// Endpoint of the object store, for example `https://s3.example.com` or
/// `http://127.0.0.1:8333` for a local gateway.
pub const ENDPOINT_ENV: &str = "UKIYO_S3_ENDPOINT";
/// Bucket this backend owns. Nothing outside it is ever addressed.
pub const BUCKET_ENV: &str = "UKIYO_S3_BUCKET";
/// Request signing region. Providers that ignore regions still need a value.
pub const REGION_ENV: &str = "UKIYO_S3_REGION";
/// Key prefix all blobs live under, so several archives may share one bucket.
pub const PREFIX_ENV: &str = "UKIYO_S3_PREFIX";
/// Name this backend carries in error messages.
pub const NAME_ENV: &str = "UKIYO_S3_NAME";
/// Static credentials identifier.
pub const ACCESS_KEY_ENV: &str = "UKIYO_S3_ACCESS_KEY_ID";
/// Static credentials secret. Never leaves this process.
pub const SECRET_KEY_ENV: &str = "UKIYO_S3_SECRET_ACCESS_KEY";

/// Region used when [`REGION_ENV`] is unset. S3-compatible providers that have
/// no regions (SeaweedFS, MinIO) still require a well-formed one to sign with.
pub const DEFAULT_REGION: &str = "us-east-1";

/// Prefix used when [`PREFIX_ENV`] is unset.
pub const DEFAULT_PREFIX: &str = "blobs";

/// Longest S3 object key. The prefix and separator share this budget, so an
/// identifier longer than what is left of it is refused rather than truncated.
const MAX_KEY_BYTES: usize = 1024;

/// Longest provider message quoted into a [`BackendError::Unavailable`] reason.
const MAX_DETAIL_CHARS: usize = 200;

/// Name reported in errors when [`S3Config::name`] is not set.
pub const DEFAULT_BACKEND_NAME: &str = "s3";

/// How the bucket is placed in a request address.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AddressingStyle {
    /// `https://endpoint/bucket/key`. Needs no wildcard DNS, so it is the default.
    #[default]
    Path,
    /// `https://bucket.endpoint/key`, which some providers require.
    VirtualHosted,
}

/// Where a backend connects and what it writes to. Read from the environment by
/// [`S3Config::from_env`]; ADR-0006 keeps credentials out of the repository.
///
/// `Debug` is written by hand so the credentials never reach a log.
#[derive(Clone, Eq, PartialEq)]
pub struct S3Config {
    /// Names this backend in error messages, because two providers may use the
    /// same bucket name.
    pub name: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: String,
    pub access_key: String,
    pub secret_key: String,
    pub addressing: AddressingStyle,
    /// Whether synced writes survive reopening this backend. It is a property of
    /// the provider that cannot be probed at connect time, so it is `false`
    /// unless whoever configures the backend has evidence for it.
    pub durable_reopen: bool,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3Config")
            .field("name", &self.name)
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .field("addressing", &self.addressing)
            .field("durable_reopen", &self.durable_reopen)
            .finish()
    }
}

impl S3Config {
    /// Read the configuration from the environment. The error names the
    /// variables that are missing or empty and never quotes a value.
    pub fn from_env() -> Result<Self, String> {
        Self::read(|name| match std::env::var(name) {
            Ok(value) => Some(value),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(_)) => Some(String::new()),
        })
    }

    /// [`S3Config::from_env`] with the environment lookup injected, so the rules
    /// are testable without mutating the process environment.
    fn read(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut missing: Vec<String> = Vec::new();
        let mut required = |name: &str| -> Option<String> {
            let Some(raw) = get(name) else {
                missing.push(name.to_owned());
                return None;
            };
            let value = raw.trim().to_owned();
            if value.is_empty() {
                missing.push(name.to_owned());
                return None;
            }
            Some(value)
        };
        let endpoint = required(ENDPOINT_ENV);
        let bucket = required(BUCKET_ENV);
        let access_key = required(ACCESS_KEY_ENV);
        let secret_key = required(SECRET_KEY_ENV);

        let region = match get(REGION_ENV) {
            Some(value) if !value.trim().is_empty() => value.trim().to_owned(),
            _ => DEFAULT_REGION.to_owned(),
        };
        let prefix = match get(PREFIX_ENV) {
            Some(value) if !value.trim().is_empty() => value.trim().to_owned(),
            _ => DEFAULT_PREFIX.to_owned(),
        };

        let (Some(endpoint), Some(bucket), Some(access_key), Some(secret_key)) =
            (endpoint, bucket, access_key, secret_key)
        else {
            missing.sort();
            missing.dedup();
            return Err(format!(
                "missing storage provider configuration: {}",
                missing.join(", ")
            ));
        };

        let name = match get(NAME_ENV) {
            Some(value) if !value.trim().is_empty() => value.trim().to_owned(),
            _ => DEFAULT_BACKEND_NAME.to_owned(),
        };

        let config = Self {
            name,
            addressing: AddressingStyle::default(),
            durable_reopen: false,
            endpoint,
            bucket,
            region,
            prefix,
            access_key,
            secret_key,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if !self.endpoint.starts_with("http://") && !self.endpoint.starts_with("https://") {
            return Err(format!(
                "{ENDPOINT_ENV} must name an http or https endpoint, and it does not"
            ));
        }
        if self.bucket.len() < 3 || self.bucket.len() > 63 {
            return Err(format!(
                "{BUCKET_ENV} must be between 3 and 63 characters, and it is {}",
                self.bucket.len()
            ));
        }
        validate_prefix(&self.prefix).ok_or_else(|| {
            format!(
                "{PREFIX_ENV} must be one or more key segments that are neither empty nor `.` \
                 nor `..`, with no leading or trailing separator"
            )
        })?;
        Ok(())
    }
}

/// A [`BlobBackend`] storing payloads as objects under one prefix of one bucket.
///
/// A handle holds a configured client and nothing else: two handles over the
/// same configuration see each other's writes, which is what the conformance
/// reopen rule checks.
#[derive(Debug)]
pub struct S3Backend {
    bucket: Box<Bucket>,
    label: String,
    prefix: String,
    durable_reopen: bool,
}

impl S3Backend {
    /// Build a client for `config` and check that the provider enforces
    /// `If-None-Match: *`: a throwaway key under `{prefix}/.probe/` is written twice and
    /// the second write must be refused with `412`. A provider that accepts it
    /// cannot back the create-only rule, so connecting fails naming the bucket.
    ///
    /// This shows the provider enforces the header on sequential writes. It does
    /// not show the check is atomic under a race.
    pub fn connect(config: &S3Config) -> Result<Self, BackendError> {
        let backend = Self::build(config)?;
        backend.probe_conditional_writes()?;
        Ok(backend)
    }

    /// Build a client for `config` without making a request.
    fn build(config: &S3Config) -> Result<Self, BackendError> {
        config
            .validate()
            .map_err(|reason| BackendError::Unavailable { reason })?;
        let credentials = Credentials::new(
            Some(&config.access_key),
            Some(&config.secret_key),
            None,
            None,
            None,
        )
        .map_err(|error| BackendError::Unavailable {
            reason: format!("cannot configure storage credentials: {error}"),
        })?;
        let region = Region::Custom {
            region: config.region.clone(),
            endpoint: config.endpoint.clone(),
        };
        let bucket = Bucket::new(&config.bucket, region, credentials).map_err(|error| {
            BackendError::Unavailable {
                reason: format!("cannot configure storage client: {error}"),
            }
        })?;
        let bucket = match config.addressing {
            AddressingStyle::Path => bucket.with_path_style(),
            AddressingStyle::VirtualHosted => bucket,
        };
        Ok(Self {
            bucket,
            label: format!("{} (bucket {})", config.name, config.bucket),
            prefix: config.prefix.clone(),
            durable_reopen: config.durable_reopen,
        })
    }

    fn probe_conditional_writes(&self) -> Result<(), BackendError> {
        // Inside the prefix, so credentials limited to `{prefix}/*` are enough.
        let key = format!("{}{}", self.key_prefix(), probe_name());
        let first = self.put_if_none_match(&key)?;
        let second = if success(first.0) {
            self.put_if_none_match(&key)
        } else {
            Err(self.refused("probe conditional writes", &key, first.0, &first.1))
        };
        // Leave nothing behind, whichever way the probe went.
        let _ = self.bucket.delete_object(&key);
        let (status, body) = second?;
        match status {
            412 => Ok(()),
            status if success(status) => Err(BackendError::Unavailable {
                reason: format!(
                    "backend {} accepted a second write with `If-None-Match: *`, so it does \
                     not enforce create-only writes and cannot store blobs",
                    self.label
                ),
            }),
            status => Err(self.refused("probe conditional writes", &key, status, &body)),
        }
    }

    fn put_if_none_match(&self, key: &str) -> Result<(u16, Vec<u8>), BackendError> {
        let mut headers = http::HeaderMap::new();
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
        let response = self
            .bucket
            .put_object_with_headers(key, b"probe", Some(headers))
            .map_err(|error| self.unavailable("probe conditional writes", &error))?;
        Ok((response.status_code(), response.bytes().to_vec()))
    }

    /// The key prefix this backend addresses, with its trailing separator.
    fn key_prefix(&self) -> String {
        format!("{}/", self.prefix)
    }

    /// The object key holding `blob`, or the reason the identifier cannot be a
    /// key here.
    fn key(&self, blob: &BlobId) -> Result<String, BackendError> {
        let identifier = blob.0.as_str();
        let refused = |reason: &str| BackendError::Unavailable {
            reason: format!(
                "blob identifier {identifier:?} cannot be stored in backend {}: {reason}",
                self.label
            ),
        };
        if identifier.is_empty() {
            return Err(refused("the empty identifier addresses the prefix itself"));
        }
        if identifier.starts_with(PROBE_SEGMENT) {
            return Err(refused("`.probe/` is reserved for the connect-time probe"));
        }
        if identifier.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(refused("it contains a control character"));
        }
        if identifier
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        {
            return Err(refused(
                "it contains a `.` or `..` segment, which a request path may resolve to a \
                 different key",
            ));
        }
        let key = format!("{}{identifier}", self.key_prefix());
        if key.len() > MAX_KEY_BYTES {
            return Err(refused(&format!(
                "the key it would produce is {} bytes, over the provider limit of \
                 {MAX_KEY_BYTES}",
                key.len()
            )));
        }
        Ok(key)
    }

    fn unavailable(&self, operation: &str, error: &S3Error) -> BackendError {
        BackendError::Unavailable {
            reason: format!(
                "cannot {operation} in backend {}: {}",
                self.label,
                detail(&error.to_string())
            ),
        }
    }

    /// A failed provider response, named by status and — except for the two
    /// statuses whose body quotes the caller's credential — by the provider's
    /// own message. `subject` is the blob identifier or key the request named.
    fn refused(&self, operation: &str, subject: &str, status: u16, body: &[u8]) -> BackendError {
        let reason = match status {
            401 | 403 => format!(
                "cannot {operation} in backend {}: the provider refused the request with HTTP \
                 {status}, which is a credential or bucket-policy failure; its response is not \
                 quoted because providers name the access key in it",
                self.label
            ),
            _ => format!(
                "cannot {operation} in backend {}: HTTP {status} for blob {subject}, {}",
                self.label,
                detail(&String::from_utf8_lossy(body))
            ),
        };
        BackendError::Unavailable { reason }
    }

    /// A `404` for a blob. `NoSuchBucket` is a missing bucket, not a missing
    /// blob, so it is `Unavailable`; a store whose bucket is gone has lost every
    /// copy and must not report that as blobs that were never there.
    fn missing(&self, operation: &str, blob: &BlobId, body: &[u8]) -> BackendError {
        if is_no_such_bucket(body) {
            self.refused(operation, &blob.0, 404, body)
        } else {
            BackendError::NotFound { blob: blob.clone() }
        }
    }
}

/// Whether a provider error body carries the `NoSuchBucket` code.
fn is_no_such_bucket(body: &[u8]) -> bool {
    String::from_utf8_lossy(body).contains("<Code>NoSuchBucket</Code>")
}

/// Identifiers under this segment are reserved for the connect-time probe: `put`
/// and its peers refuse them and `list` never reports them.
const PROBE_SEGMENT: &str = ".probe/";

/// A name for one connect-time probe, unique to this process and moment.
fn probe_name() -> String {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "{PROBE_SEGMENT}{}-{nanos}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn success(status: u16) -> bool {
    (200..300).contains(&status)
}

impl BlobBackend for S3Backend {
    fn put(&mut self, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError> {
        let key = self.key(blob)?;

        // Refuse before sending anything. The conditional write below is what
        // settles a race, but the common case is a blob that is simply already
        // there, and that costs a HEAD rather than a payload.
        let (_, status) = self
            .bucket
            .head_object(&key)
            .map_err(|error| self.unavailable("store a blob", &error))?;
        if status == 404 {
            // Absent, so the create may go ahead.
        } else if success(status) {
            return Err(BackendError::AlreadyExists { blob: blob.clone() });
        } else {
            return Err(self.refused("store a blob", &blob.0, status, &[]));
        }

        let mut headers = http::HeaderMap::new();
        headers.insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
        let response = self
            .bucket
            .put_object_with_headers(&key, bytes, Some(headers))
            .map_err(|error| self.unavailable("store a blob", &error))?;
        let status = response.status_code();
        if status == 412 {
            // The provider honoured the precondition: someone created it first.
            return Err(BackendError::AlreadyExists { blob: blob.clone() });
        }
        if !success(status) {
            return Err(self.refused("store a blob", &blob.0, status, response.bytes()));
        }
        self.confirm_stored(&key, blob, bytes)
    }

    fn get(&self, blob: &BlobId) -> Result<Vec<u8>, BackendError> {
        let key = self.key(blob)?;
        let response = self
            .bucket
            .get_object(&key)
            .map_err(|error| self.unavailable("read a blob", &error))?;
        let status = response.status_code();
        if status == 404 {
            return Err(self.missing("read a blob", blob, response.bytes()));
        }
        if !success(status) {
            return Err(self.refused("read a blob", &blob.0, status, response.bytes()));
        }
        Ok(response.bytes().to_vec())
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
        let key = self.key(blob)?;
        let (_, status) = self
            .bucket
            .head_object(&key)
            .map_err(|error| self.unavailable("confirm a blob is committed", &error))?;
        if status == 404 {
            // A HEAD answer has no body to tell a missing blob from a missing
            // bucket, so ask again with a GET, which does.
            let operation = "confirm a blob is committed";
            let response = self
                .bucket
                .get_object(&key)
                .map_err(|error| self.unavailable(operation, &error))?;
            return match response.status_code() {
                404 => Err(self.missing(operation, blob, response.bytes())),
                status if success(status) => Ok(()),
                status => Err(self.refused(operation, &blob.0, status, response.bytes())),
            };
        }
        if !success(status) {
            return Err(self.refused("confirm a blob is committed", &blob.0, status, &[]));
        }
        Ok(())
    }

    fn delete(&mut self, blob: &BlobId) -> Result<(), BackendError> {
        let key = self.key(blob)?;
        let response = self
            .bucket
            .delete_object(&key)
            .map_err(|error| self.unavailable("delete a blob", &error))?;
        let status = response.status_code();
        // An object store answers a delete of an absent key with 204 or 404
        // depending on the provider. Both mean the payload is not there, which is
        // what a replayed cleanup asked for. A missing bucket is not that.
        if status == 404 && !is_no_such_bucket(response.bytes()) {
            return Ok(());
        }
        if !success(status) {
            return Err(self.refused("delete a blob", &blob.0, status, response.bytes()));
        }
        Ok(())
    }

    fn list(&self) -> Result<Vec<StoredBlob>, BackendError> {
        let prefix = self.key_prefix();
        let pages = self
            .bucket
            .list(prefix.clone(), None)
            .map_err(|error| self.unavailable("list stored blobs", &error))?;
        let mut stored = Vec::new();
        for page in pages {
            for object in page.contents {
                let Some(identifier) = object.key.strip_prefix(&prefix) else {
                    // A key the archive did not write, left in the bucket by
                    // anything else. Reporting it as a blob would invent a copy.
                    continue;
                };
                if identifier.is_empty() || identifier.starts_with(PROBE_SEGMENT) {
                    continue;
                }
                stored.push(StoredBlob {
                    blob: BlobId(identifier.to_owned()),
                    size_bytes: object.size,
                });
            }
        }
        stored.sort_unstable_by(|left, right| left.blob.cmp(&right.blob));
        Ok(stored)
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            durable_reopen: self.durable_reopen,
        }
    }
}

impl S3Backend {
    /// The read-back that closes the create-only rule: the payload at `key` must
    /// be the bytes this call sent.
    fn confirm_stored(&self, key: &str, blob: &BlobId, bytes: &[u8]) -> Result<(), BackendError> {
        let response = self
            .bucket
            .get_object(key)
            .map_err(|error| self.unavailable("confirm a stored blob", &error))?;
        let status = response.status_code();
        if status == 404 {
            return Err(BackendError::Unavailable {
                reason: format!(
                    "backend {} accepted a payload for blob {} and then answered the \
                     verification read with HTTP 404, so the write cannot be counted as a copy",
                    self.label, blob.0
                ),
            });
        }
        if !success(status) {
            return Err(self.refused("confirm a stored blob", &blob.0, status, response.bytes()));
        }
        if response.bytes().as_ref() != bytes {
            return Err(BackendError::AlreadyExists { blob: blob.clone() });
        }
        Ok(())
    }
}

/// `Some(prefix)` when `prefix` is usable as a key prefix: one or more non-empty
/// segments, none of them `.` or `..`, with no leading or trailing separator.
fn validate_prefix(prefix: &str) -> Option<String> {
    if prefix.is_empty() || prefix.starts_with('/') || prefix.ends_with('/') {
        return None;
    }
    if prefix
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return None;
    }
    if prefix.len() >= MAX_KEY_BYTES {
        return None;
    }
    Some(prefix.to_owned())
}

/// A provider message trimmed to fit a reason string: one line, no control
/// characters, at most [`MAX_DETAIL_CHARS`] characters, cut on a character
/// boundary. An empty message is reported as such rather than left out, so a
/// reason never reads as though the provider said something it did not.
fn detail(message: &str) -> String {
    let mut trimmed = String::new();
    for character in message.chars() {
        if character.is_control() {
            trimmed.push(' ');
        } else {
            trimmed.push(character);
        }
    }
    let trimmed = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        return "the provider returned no message".to_owned();
    }
    if trimmed.chars().count() <= MAX_DETAIL_CHARS {
        return trimmed;
    }
    let mut clipped = String::new();
    for character in trimmed.chars().take(MAX_DETAIL_CHARS) {
        let _ = write!(clipped, "{character}");
    }
    clipped.push('…');
    clipped
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use super::{
        ACCESS_KEY_ENV, AddressingStyle, BUCKET_ENV, DEFAULT_BACKEND_NAME, DEFAULT_PREFIX,
        DEFAULT_REGION, ENDPOINT_ENV, PREFIX_ENV, REGION_ENV, S3Backend, S3Config, SECRET_KEY_ENV,
        detail, is_no_such_bucket, validate_prefix,
    };
    use storage_backend::{BackendError, BlobBackend};
    use storage_model::BlobId;

    /// Configuration that never resolves to a real store, shared by the tests
    /// that only exercise key mapping and error wording.
    fn config() -> S3Config {
        S3Config {
            name: "test-provider".to_owned(),
            endpoint: "http://127.0.0.1:1".to_owned(),
            bucket: "ukiyo-test".to_owned(),
            region: DEFAULT_REGION.to_owned(),
            prefix: DEFAULT_PREFIX.to_owned(),
            access_key: "test-access".to_owned(),
            secret_key: "test-secret".to_owned(),
            addressing: AddressingStyle::Path,
            durable_reopen: false,
        }
    }

    fn backend() -> S3Backend {
        S3Backend::build(&config()).unwrap()
    }

    /// Serves one canned response per connection, in order, and returns the
    /// request lines it saw. Every response closes its connection.
    fn fake_provider(responses: Vec<&'static str>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for response in responses {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0_u8; 8192];
                let read = stream.read(&mut buffer).unwrap();
                let request = String::from_utf8_lossy(&buffer[..read]);
                seen.push(request.lines().next().unwrap_or_default().to_owned());
                stream.write_all(response.as_bytes()).unwrap();
            }
            seen
        });
        (endpoint, handle)
    }

    const CREATED: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const PRECONDITION_FAILED: &str =
        "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const DELETED: &str = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";

    #[test]
    fn a_provider_that_refuses_a_second_conditional_write_connects_and_leaves_nothing() {
        let (endpoint, server) = fake_provider(vec![CREATED, PRECONDITION_FAILED, DELETED]);
        let connected = S3Backend::connect(&S3Config {
            endpoint,
            ..config()
        });
        assert!(connected.is_ok(), "{:?}", connected.err());
        let seen = server.join().unwrap();
        assert!(
            seen[0].starts_with("PUT /ukiyo-test/blobs/.probe/"),
            "{seen:?}"
        );
        assert!(
            seen[1].starts_with("PUT /ukiyo-test/blobs/.probe/"),
            "{seen:?}"
        );
        assert!(
            seen[2].starts_with("DELETE /ukiyo-test/blobs/.probe/"),
            "{seen:?}"
        );
    }

    #[test]
    fn a_leftover_probe_key_is_not_listed_as_a_blob() {
        const LISTING: &str = "<ListBucketResult><Name>ukiyo-test</Name><Prefix>blobs/</Prefix>\
            <IsTruncated>false</IsTruncated>\
            <Contents><Key>blobs/.probe/1-2-3</Key><LastModified>2027-01-01T00:00:00Z</LastModified>\
            <Size>5</Size></Contents>\
            <Contents><Key>blobs/photo</Key><LastModified>2027-01-01T00:00:00Z</LastModified>\
            <Size>7</Size></Contents></ListBucketResult>";
        let response: &'static str = Box::leak(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{LISTING}",
                LISTING.len()
            )
            .into_boxed_str(),
        );
        let (endpoint, server) = fake_provider(vec![response]);
        let backend = S3Backend::build(&S3Config {
            endpoint,
            ..config()
        })
        .unwrap();
        let listed = backend.list().unwrap();
        server.join().unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].blob.0, "photo");
    }

    #[test]
    fn a_provider_that_accepts_a_second_conditional_write_is_refused_naming_the_bucket() {
        let (endpoint, server) = fake_provider(vec![CREATED, CREATED, DELETED]);
        let refused = S3Backend::connect(&S3Config {
            endpoint,
            ..config()
        })
        .unwrap_err();
        server.join().unwrap();
        match refused {
            BackendError::Unavailable { reason } => {
                assert!(reason.contains("ukiyo-test"), "{reason}");
                assert!(reason.contains("test-provider"), "{reason}");
                assert!(reason.contains("If-None-Match"), "{reason}");
            }
            other => panic!("expected an unavailable backend, got {other:?}"),
        }
    }

    #[test]
    fn debug_output_never_contains_the_credentials() {
        let printed = format!("{:?}", config());
        assert!(!printed.contains("test-secret"), "{printed}");
        assert!(!printed.contains("test-access"), "{printed}");
        assert!(printed.contains("ukiyo-test"), "{printed}");
    }

    #[test]
    fn durability_is_reported_as_configured_and_is_false_by_default() {
        assert!(!backend().capabilities().durable_reopen);
        let durable = S3Backend::build(&S3Config {
            durable_reopen: true,
            ..config()
        })
        .unwrap();
        assert!(durable.capabilities().durable_reopen);
    }

    #[test]
    fn a_missing_bucket_is_told_apart_from_a_missing_blob() {
        let backend = backend();
        let blob = BlobId("blob-1".to_owned());
        let no_bucket = b"<Error><Code>NoSuchBucket</Code></Error>";
        let no_key = b"<Error><Code>NoSuchKey</Code></Error>";
        assert!(is_no_such_bucket(no_bucket));
        assert!(!is_no_such_bucket(no_key));
        assert!(matches!(
            backend.missing("read a blob", &blob, no_key),
            BackendError::NotFound { .. }
        ));
        match backend.missing("read a blob", &blob, no_bucket) {
            BackendError::Unavailable { reason } => {
                assert!(reason.contains("NoSuchBucket"), "{reason}");
                assert!(reason.contains("test-provider"), "{reason}");
            }
            other => panic!("expected an unavailable backend, got {other:?}"),
        }
    }

    const HEAD_NOT_FOUND: &str =
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const GET_NO_SUCH_KEY: &str = "HTTP/1.1 404 Not Found\r\nContent-Length: 40\r\n\
        Connection: close\r\n\r\n<Error><Code>NoSuchKey</Code></Error>     ";
    const GET_SERVER_ERROR: &str =
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    fn sync_against(responses: Vec<&'static str>) -> Result<(), BackendError> {
        let (endpoint, server) = fake_provider(responses);
        let mut backend = S3Backend::build(&S3Config {
            endpoint,
            ..config()
        })
        .unwrap();
        let outcome = backend.sync(&BlobId("blob-1".to_owned()));
        server.join().unwrap();
        outcome
    }

    #[test]
    fn sync_reports_a_blob_absent_only_when_the_follow_up_get_says_no_such_key() {
        let outcome = sync_against(vec![HEAD_NOT_FOUND, GET_NO_SUCH_KEY]);
        assert!(
            matches!(outcome, Err(BackendError::NotFound { .. })),
            "{outcome:?}"
        );
    }

    #[test]
    fn sync_reports_a_server_error_on_the_follow_up_get_as_unavailable() {
        match sync_against(vec![HEAD_NOT_FOUND, GET_SERVER_ERROR]) {
            Err(BackendError::Unavailable { reason }) => {
                assert!(reason.contains("HTTP 500"), "{reason}");
            }
            other => panic!("expected an unavailable backend, got {other:?}"),
        }
    }

    #[test]
    fn a_key_holds_the_identifier_under_the_configured_prefix() {
        let backend = backend();
        assert_eq!(
            backend.key(&BlobId("media/photo".to_owned())).unwrap(),
            "blobs/media/photo"
        );
        // Literal keys, so what `list` reports round-trips to the same blob.
        for identifier in ["plain", "a/b/c", "UPPER.Case", "spaced key", "tilde~1"] {
            assert_eq!(
                backend.key(&BlobId(identifier.to_owned())).unwrap(),
                format!("blobs/{identifier}"),
                "{identifier}"
            );
        }
    }

    #[test]
    fn identifiers_a_key_cannot_hold_are_refused_without_a_request() {
        let backend = backend();
        let hostile = [
            "",
            "..",
            "../escape",
            ".probe/left-behind",
            "a/../escape",
            "./now-here",
            "nul\0inside",
            "tab\there",
            "del\x7f",
        ];
        for identifier in hostile {
            match backend.key(&BlobId(identifier.to_owned())) {
                Err(BackendError::Unavailable { reason }) => {
                    assert!(
                        reason.contains("cannot be stored"),
                        "{identifier}: {reason}"
                    );
                }
                other => panic!("expected {identifier:?} to be refused, got {other:?}"),
            }
        }
        // An identifier is refused for length only once the prefix is counted:
        // the same identifier still fits while the budget allows it.
        let exact = "x".repeat(1024 - "blobs/".len());
        assert!(backend.key(&BlobId(exact.clone())).is_ok());
        match backend.key(&BlobId(format!("{exact}y"))) {
            Err(BackendError::Unavailable { reason }) => {
                assert!(reason.contains("over the provider limit"), "{reason}");
            }
            other => panic!("expected an over-long identifier to be refused, got {other:?}"),
        }
    }

    #[test]
    fn an_unreachable_provider_reports_unavailable_without_the_secret() {
        // Port 1 is not listening, so every operation fails inside the client.
        // What matters is the shape of the reason: it names the bucket and the
        // operation and never repeats the secret.
        let mut backend = backend();
        let blob = BlobId("blob-1".to_owned());
        let mut reasons: Vec<String> = Vec::new();
        let mut record = |outcome: Result<(), BackendError>| match outcome {
            Err(BackendError::Unavailable { reason }) => reasons.push(reason),
            Err(other) => panic!("expected an unavailable backend, got {other:?}"),
            Ok(()) => panic!("expected an unreachable provider to fail"),
        };
        record(backend.get(&blob).map(|_| ()));
        record(backend.verify(&blob, b"payload").map(|_| ()));
        record(backend.sync(&blob));
        record(backend.put(&blob, b"payload"));
        record(backend.delete(&blob));
        record(backend.list().map(|_| ()));
        assert_eq!(reasons.len(), 6);
        for reason in reasons {
            assert!(reason.contains("ukiyo-test"), "{reason}");
            assert!(!reason.contains("test-secret"), "{reason}");
            assert!(!reason.contains("test-access"), "{reason}");
        }
    }

    #[test]
    fn the_environment_is_read_by_name_and_only_missing_names_are_reported() {
        let values: Vec<(&str, &str)> = Vec::new();
        let read = |name: &str| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        };
        let error = S3Config::read(read).unwrap_err();
        assert!(error.contains(ENDPOINT_ENV), "{error}");
        assert!(error.contains(BUCKET_ENV), "{error}");
        assert!(error.contains(ACCESS_KEY_ENV), "{error}");
        assert!(error.contains(SECRET_KEY_ENV), "{error}");
        // Defaults only apply where a default exists at all.
        assert!(!error.contains(REGION_ENV), "{error}");
        assert!(!error.contains(PREFIX_ENV), "{error}");

        let complete = [
            (ENDPOINT_ENV, "https://s3.example.com"),
            (BUCKET_ENV, "ukiyo-archive"),
            (ACCESS_KEY_ENV, "access"),
            (SECRET_KEY_ENV, "secret"),
        ];
        let config = S3Config::read(|name| {
            complete
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
        .unwrap();
        assert_eq!(config.region, DEFAULT_REGION);
        assert_eq!(config.prefix, DEFAULT_PREFIX);
        assert_eq!(config.name, DEFAULT_BACKEND_NAME);
        assert_eq!(config.addressing, AddressingStyle::Path);
        assert!(!config.durable_reopen);

        // An endpoint that is not an address and a prefix that could escape are
        // both refused by name, before any client is built.
        let error = S3Config::read(|name| {
            complete
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        })
        .and_then(|config| {
            let mut escaped = config;
            escaped.prefix = "blobs/..".to_owned();
            S3Config::validate(&escaped).map(|()| escaped)
        })
        .unwrap_err();
        assert!(error.contains(PREFIX_ENV), "{error}");
    }

    #[test]
    fn a_prefix_is_accepted_only_where_it_addresses_the_backends_own_keys() {
        assert_eq!(validate_prefix("blobs").as_deref(), Some("blobs"));
        assert_eq!(validate_prefix("a/b/c").as_deref(), Some("a/b/c"));
        for prefix in ["", "/blobs", "blobs/", "a//b", ".", "..", "a/../b"] {
            assert_eq!(validate_prefix(prefix), None, "{prefix:?}");
        }
    }

    #[test]
    fn a_provider_message_is_trimmed_and_never_runs_into_a_reason_unbounded() {
        assert_eq!(
            detail("<Error><Code>NoSuchKey</Code></Error>"),
            "<Error><Code>NoSuchKey</Code></Error>"
        );
        assert_eq!(detail(""), "the provider returned no message");
        assert_eq!(
            detail("no such\nkey\r\n  at all"),
            "no such key at all".to_owned()
        );
        // Control characters become separators, and the result is one line.
        assert_eq!(detail("a\u{1}b\u{0}c"), "a b c");
        let long = detail(&"e".repeat(5_000));
        assert_eq!(long.chars().count(), super::MAX_DETAIL_CHARS + 1);
        assert!(long.ends_with('…'), "{long}");
    }
}
