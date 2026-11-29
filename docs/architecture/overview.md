# Architecture Overview

Proposed components: clients (mobile/web), Rust API (candidate Axum/Tokio), PostgreSQL, encrypted object storage, media and storage workers, shared crypto/protocol/archive/storage crates.

Clients perform sensitive key operations. Server/workers handle encrypted payloads and authorized metadata. Adapters expose backend operations; resource and policy layers control placement.

Protocol serialization and crypto versions must be explicit and tested cross-client. Observability must exclude plaintext, secrets and sensitive metadata.
