# Replication worker
Replication and verification execution.

The execution logic lives in `crates/storage/replication-worker`
(`storage-replication` plans, this crate runs). A worker run is opened over one
journal file:

```rust,ignore
let mut worker = ReplicationWorker::open(policy, replication_limits, execution_limits, journal_path)?;
loop {
    let requests = worker.poll(&mut snapshot, &placements, now_unix)?;
    if requests.is_empty() {
        break;
    }
    for request in requests {
        // Move the payload from `request.source` to `request.destination`, read it
        // back and report what was observed.
        worker.report(&mut snapshot, &request.id, verification, now_unix)?;
    }
}
let owed = worker.status(&snapshot, &placements)?;
```

The worker never touches a backend: it names the source, the destination and the
replica a verified copy produces, and the caller reports what it read back. Only the
caller can know whether bytes landed, so that is where the I/O belongs. What the
worker guarantees is the accounting around it — a copy is admitted before it starts,
journalled before its side effect and settled after it, and a destination is recorded
only once its read-back matches.

Because the journal is the run's memory, restarting a worker over the same path is
what recovers an interrupted run: it repeats the copies it cannot prove finished,
keeps the budget the interrupted run spent, and reports a copy whose work is no longer
required instead of forgetting it.

Run the scenarios with `cargo test -p replication_worker`. They drive both the
simulated backend (with injected faults) and the local-fs adapter, and cut a run off
at every point a process can die.

Not yet built here: scheduling cadence and the transport that feeds the worker fresh
snapshots and placements. Those belong to the service binary, which is still out of
scope; what exists is the durable execution the service is built on.
