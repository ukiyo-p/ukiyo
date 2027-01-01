#!/usr/bin/env bash
# Run the S3 adapter's conformance suite against a real S3-compatible service.
#
#   scripts/local-s3.sh          # from crates/storage/adapters/s3
#   bash crates/storage/adapters/s3/scripts/local-s3.sh   # from the repository root
#
# No provider account and no Docker: it downloads the pinned SeaweedFS release,
# verifies it against the SHA-256 pinned in this script, starts its S3 gateway on
# loopback, creates a throwaway bucket with generated test-only credentials,
# runs crates/storage/adapters/s3/tests/conformance.rs against it, and stops the
# service on the way out. Nothing is written outside the cache directory, a
# temporary working directory, and the bucket.
#
# The bucket is created through the gateway's own admin endpoint rather than with
# a signed PutBucket request, because hand-writing that signature in shell would
# mean hand-rolling request signing, which PRD Security rules out.
#
# MinIO is deliberately not used: its official images are no longer publicly
# downloadable and its community repository is archived (ADR-0006, issue #103).

set -euo pipefail

SEAWEEDEFS_VERSION="${SEAWEEDEFS_VERSION:-4.59}"
ASSET="linux_amd64.tar.gz"
PINNED_SHA256_4_59="6d4d63ecde9772b34aea4a23d159179dab050ad5d0163d2718d619c88728d8ab"
EXPECTED_SHA256="${SEAWEEDFS_SHA256:-}"
if [ -z "$EXPECTED_SHA256" ] && [ "$SEAWEEDEFS_VERSION" = "4.59" ]; then
  EXPECTED_SHA256="$PINNED_SHA256_4_59"
fi
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/ukiyo/seaweedfs/${SEAWEEDEFS_VERSION}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ukiyo-s3-conformance.XXXXXX")"
CRATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "$CRATE_DIR/../../../.." && pwd)"

# A port is free when nothing answers a connection on it. SeaweedFS cannot be
# told to pick its own ports, and a shared runner may already hold the default
# ones, so each of the four is chosen here; an explicit UKIYO_S3_TEST_*_PORT is
# still honoured. Each server also opens its gRPC port at offset 10000, so a
# candidate is only free when both halves are.
port_is_free() {
  ! curl -s -o /dev/null --max-time 1 "http://127.0.0.1:${1}/"
}

first_free_port() {
  local from="$1" candidate
  for candidate in $(seq "$from" "$((from + 40))"); do
    if port_is_free "$candidate" && port_is_free "$((candidate + 10000))"; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  echo "no free loopback port pair at or above ${from}" >&2
  return 1
}

MASTER_PORT="${UKIYO_S3_TEST_MASTER_PORT:-$(first_free_port 9333)}"
VOLUME_PORT="${UKIYO_S3_TEST_VOLUME_PORT:-$(first_free_port 8080)}"
FILER_PORT="${UKIYO_S3_TEST_FILER_PORT:-$(first_free_port 8888)}"
S3_PORT="${UKIYO_S3_TEST_S3_PORT:-$(first_free_port 8333)}"

# Test-only, generated per run, never committed and never sent anywhere but the
# loopback gateway this script started.
BUCKET="ukiyo-conformance-$$"
ACCESS_KEY="ukiyo-test-access"
SECRET_KEY="ukiyo-test-secret-$$-$(date +%s)"
WEED_PID=""

stop_gateway() {
  if [ -n "$WEED_PID" ] && kill -0 "$WEED_PID" 2>/dev/null; then
    kill "$WEED_PID" 2>/dev/null || true
    wait "$WEED_PID" 2>/dev/null || true
  fi
  rm -rf "$WORK_DIR"
}
trap stop_gateway EXIT

# 1. The pinned release, verified against a digest kept in this script rather than
# fetched from the release, so a replaced release asset is detected.
mkdir -p "$CACHE_DIR"
if [ ! -x "$CACHE_DIR/weed" ]; then
  base="https://github.com/seaweedfs/seaweedfs/releases/download/${SEAWEEDEFS_VERSION}"
  curl -fsSL --retry 3 -o "$CACHE_DIR/$ASSET" "$base/$ASSET"
  if [ -z "$EXPECTED_SHA256" ]; then
    echo "seaweedfs ${SEAWEEDEFS_VERSION}: no pinned digest; set SEAWEEDFS_SHA256" >&2
    exit 1
  fi
  printf '%s  %s\n' "$EXPECTED_SHA256" "$CACHE_DIR/$ASSET" | sha256sum --check --strict --status - || {
    echo "seaweedfs ${SEAWEEDEFS_VERSION}: download does not match the pinned SHA-256" >&2
    exit 1
  }
  tar -xzf "$CACHE_DIR/$ASSET" -C "$CACHE_DIR"
  chmod +x "$CACHE_DIR/weed"
fi

# 2. The gateway, on loopback only. The master refuses to start unless its meta
# folder already exists and is writable, so the data directory is made first.
mkdir -p "$WORK_DIR/data"
"$CACHE_DIR/weed" server \
  -dir="$WORK_DIR/data" \
  -ip=127.0.0.1 \
  -ip.bind=127.0.0.1 \
  -master.port="$MASTER_PORT" \
  -volume.port="$VOLUME_PORT" \
  -filer \
  -filer.port="$FILER_PORT" \
  -s3 \
  -s3.port="$S3_PORT" >"$WORK_DIR/weed.log" 2>&1 &
WEED_PID=$!

ready=""
for _ in $(seq 1 120); do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
    "http://127.0.0.1:${S3_PORT}/" || true)"
  if [ "$code" = "200" ] || [ "$code" = "403" ]; then
    ready="yes"
    break
  fi
  if ! kill -0 "$WEED_PID" 2>/dev/null; then
    echo "seaweedfs exited before the S3 gateway came up; last log lines:" >&2
    tail -n 20 "$WORK_DIR/weed.log" >&2 || true
    exit 1
  fi
  sleep 0.5
done
if [ -z "$ready" ]; then
  echo "seaweedfs S3 gateway did not answer on port ${S3_PORT}" >&2
  tail -n 20 "$WORK_DIR/weed.log" >&2 || true
  exit 1
fi

# 3. A throwaway bucket, created through the gateway's own admin endpoint. A
# signed PutBucket from shell would mean hand-rolling request signing, which PRD
# Security rules out; on SeaweedFS a bucket is a directory the filer serves under
# /buckets, and that filer is loopback-only and unauthenticated here. The adapter
# then reaches the bucket over the S3 port with the test credentials below.
curl -fsS --retry 10 --retry-delay 1 --retry-connrefused -o /dev/null \
  -X PUT "http://127.0.0.1:${FILER_PORT}/buckets/${BUCKET}/"

# 4. The environment the adapter reads, and the run itself.
export UKIYO_S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"
export UKIYO_S3_BUCKET="$BUCKET"
export UKIYO_S3_REGION="us-east-1"
export UKIYO_S3_ACCESS_KEY_ID="$ACCESS_KEY"
export UKIYO_S3_SECRET_ACCESS_KEY="$SECRET_KEY"

echo "s3 gateway: $UKIYO_S3_ENDPOINT bucket $UKIYO_S3_BUCKET (seaweedfs ${SEAWEEDEFS_VERSION})"
cargo test --manifest-path "$REPO_ROOT/Cargo.toml" -p s3_adapter --test conformance -- --nocapture "$@"
