---
format: OKF-1
id: ukiyo-storage-adapter-s3
version: 1
status: proposed
created: 2026-12-30
updated: 2026-12-30T19:40:00Z
author: AI-generated (Diel Cloud)
generator: Diel Cloud feature skill
human_reviewed: false
reviewer: null
review_date: null
---

# S3-compatible adapter

The archive's first production storage provider: `storage_backend::BlobBackend`
over an S3-compatible object store, per
[ADR-0006](../../../../docs/decisions/ADR-0006-s3-compatible-provider.md).

ADR-0006 settles the first provider as S3-compatible and says plainly that the
local filesystem (`adapters/local-fs`) and simulated (`adapters/simulated`)
backends are **development and test adapters** — they do not count as that
provider. This crate is the provider; those two remain what they were.

The wire protocol, request signing (SigV4, via `hmac` + `sha2`) and XML response
parsing are all `rust-s3`. Nothing here implements signing, hashing or an HTTP
client (PRD Security: "no custom cryptography").

## Configuration

Everything comes from the environment. ADR-0006: "Credentials stay outside the
repository." Nothing is read from a config file and nothing is committed.

| Variable | Required | Meaning |
|---|---|---|
| `UKIYO_S3_ENDPOINT` | yes | `https://s3.example.com`, or `http://127.0.0.1:8333` for a local gateway |
| `UKIYO_S3_BUCKET` | yes | the one bucket this backend owns |
| `UKIYO_S3_ACCESS_KEY_ID` | yes | static credentials identifier |
| `UKIYO_S3_SECRET_ACCESS_KEY` | yes | static credentials secret; never leaves the process |
| `UKIYO_S3_REGION` | no | signing region, default `us-east-1`. Providers with no regions still need a well-formed one |
| `UKIYO_S3_PREFIX` | no | key prefix all blobs live under, default `blobs`. Lets several archives share a bucket |
| `UKIYO_S3_NAME` | no | name this backend carries in error messages, default `s3` |

`S3Config::from_env` reports a missing or empty variable by name and never quotes
a value, and it describes one backend. How several backends are configured waits
on the runtime-configuration decision (#131).

Three properties are fields on `S3Config` rather than variables, and
`from_env` leaves them at their defaults:

- `addressing`: `Path` by default, so the bucket is a path component and the
  endpoint needs no wildcard DNS; `VirtualHosted` for providers that require it.
- `durable_reopen`: `false` by default. It is reported by `capabilities()`.
- `name`: the backend name used in errors, because two providers may share a
  bucket name.

`S3Config` implements `Debug` by hand and redacts both credentials.

## Key layout

A blob is the object `{prefix}/{identifier}`, where `identifier` is the `BlobId`
verbatim — keys are literal, so `list` reports exactly the identifier a payload
was stored under, and the prefix (not an escaping scheme) is what separates this
backend's keys from anything else sharing the bucket. Keys outside the prefix are
never addressed and never reported by `list`.

Identifiers that cannot be a key here are refused as `Unavailable` rather than
rewritten: empty, control characters, a `.` or `..` segment, or one that would
push the key past 1024 bytes. The dot-segment rule exists because an object store
treats `..` as ordinary text while HTTP clients and proxies normalise it out of a
request path — such a key would be signed for one object and stored as another.

## Create-only, and what it costs

Blobs are immutable, so a second `put` must report `AlreadyExists` and keep the
first payload. Providers differ in how much of that they will do for the client,
so `put` uses three steps:

1. `HEAD` the key. Already present → `AlreadyExists`, without sending a payload.
2. `PUT` with `If-None-Match: *`. A provider that honours conditional writes
   answers `412` for a racing create and the payload never reaches the store.
3. Read the payload back and compare it with what was sent. `If-None-Match` is
   not universally honoured, and a provider that ignores it answers `200` for an
   overwrite exactly as it does for a create, so the response alone cannot tell
   the two apart. Bytes differ → `AlreadyExists`: the key holds someone else's
   payload and the caller is told, rather than being told a copy exists that does
   not. A verification read answering `404` is `Unavailable`, never success.

The read-back is one extra GET per create — it doubles read traffic on the write
path and costs one request per create on a metered provider. It catches a
provider that answers a create with someone else's bytes. It does **not** make
the rule hold on a provider that ignores `If-None-Match`: two racing writers can
each write and read back their own bytes, both get `Ok`, and the first payload is
lost.

Create-only is therefore a property of the provider, and connecting checks it.
`S3Backend::connect` writes a throwaway key under `{prefix}/.probe/` with
`If-None-Match: *` twice, requires the second write to be refused with `412`, and
deletes the key. A provider that accepts the second write is refused with an error
naming the backend and bucket. This shows the provider enforces the header on
sequential writes; it does not show the check is atomic under a race.

The key is inside the prefix so that a shared bucket needs no wider grant:
the credentials need to read, write, delete and list under `{prefix}/` only.
Identifiers starting with `.probe/` are refused, and `list` skips them, so a
probe left behind by a failed delete is never counted as a blob. On AWS S3,
reading a missing key answers `403` rather than `404` unless the credentials may
list, which `put` would report as a refusal.

## Durability claim

`sync` is honest about what an object store offers: there is no client-side
flush, and a `2xx` answer to a `PUT` **is** the provider's commit point. `sync`
confirms that commit by re-reading the object's metadata, and reports `NotFound`
for a blob the store does not hold. A bucket that does not exist is
`Unavailable`, for `get`, `sync` and `delete` alike, never `NotFound` or success.

`capabilities().durable_reopen` is the `S3Config::durable_reopen` field, `false`
unless set. It cannot be probed at connect time, and one gateway's conformance run
is not evidence for another provider. The conformance test sets it to `true` for
the SeaweedFS gateway it runs against, where `synced_writes_survive_a_reopen` is
the evidence. `tests/storage-contract/README.md` step 4 is the rule this follows:
do not set the flag to make a test green.

## Read-after-write consistency

Strong read-after-write is assumed for newly created objects, and every create
checks it in practice by reading the payload straight back (step 3 above). A
provider with eventually consistent reads would surface here as `Unavailable`
rather than as a replica the archive counted and then could not read.

## Cost and egress

- Every create is `HEAD` + `PUT` + `GET`; every `sync` is one `HEAD`; every
  delete is one `DELETE`; `list` walks the whole prefix a page at a time. On a
  metered provider those are billable requests, and `list` cost grows with the
  number of blobs under the prefix, not with what a caller wanted.
- Reading a payload back to verify a create is traffic the archive pays twice on
  the write path; reading it again for `verify` is paid again on the read path.
  Payloads retrieved from a remote provider are egress.
- Payloads are stored one `PUT` at a time, so a payload must fit a single request
  (5 GiB on AWS S3). Oversized payloads fail rather than being split: multipart
  upload is not implemented.

## Error mapping

Absent blob → `NotFound`. Name taken → `AlreadyExists`. Everything else —
connection refused, timeout, rejected signature, missing bucket
(`NoSuchBucket`), server-side failure — →
`Unavailable` naming the operation, the backend name and bucket, and the HTTP status, with a
trimmed fragment of the provider's message where that is safe. `401` and `403`
carry **no** message fragment: providers quote the access key id in that body, and
a reason string ends up in operational records, so credentials never enter one.

## Running the suite

The nine `storage-contract` rules run through `tests/conformance.rs`. With no
provider configured each rule prints a skip line and passes, so
`cargo test --workspace` stays green on forks and on CI runners with no object
store (`.github/workflows/cargo-test.yml`).

Against a real S3-compatible service, one command:

```sh
scripts/local-s3.sh          # from crates/storage/adapters/s3
```

It downloads the pinned SeaweedFS release (4.59; MinIO is excluded because its
official images are no longer publicly downloadable and its community repository
is archived), verifies it against a SHA-256 pinned in the script, starts its S3 gateway
on loopback, points the adapter at a throwaway bucket with generated test-only
credentials, runs the nine rules, and stops the gateway on the way out. Nothing
is written outside the download cache, a temporary working directory, and the
bucket. CI runs the same script in the `s3-conformance` job of
`.github/workflows/cargo-test.yml` (#104).

Each rule runs under its own prefix, so rules cannot see each other's blobs even
when they run in parallel in one bucket — several rules assert on exact `list`
results.

## Limits

- The suite proves the verification path, not its refusal: every create reads the
  payload back and compares it, and a correct provider passes that check, but no
  rule can make a provider answer the verification read with someone else's
  bytes. The connect-time probe checks that a provider refuses a sequential
  second write; whether it does so atomically under a race is not tested — see
  *Create-only*.
- Single-request payloads only (no multipart).
- One bucket, one prefix, static credentials. No cross-account roles, no
  temporary credentials, no per-blob encryption request (SSE headers are not
  set; content is encrypted by the archive before it reaches this layer).
- `list` requires the provider to report `Size` for every object, as AWS S3 and
  SeaweedFS do; a provider that omits it fails the listing rather than reporting
  a size the archive would trust.
- `#88` remains the *later* provider on an independent failure domain; this one
  is the first.
