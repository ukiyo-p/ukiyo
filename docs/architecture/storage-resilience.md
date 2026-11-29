# Storage Resilience

Separate backend adapters, schedulable resources, failure domains, classes, policy, planner, scheduler and execution.

Classes/roles: hot, warm, cold, archive and ephemeral. Replication is a protection role, not a storage class. Ephemeral resources do not count toward durability.

Model failure domains: device, enclosure, power, site, account, provider and region. Unknown characteristics remain unknown.

Policies express requirements and targets: verified replica minimums, failure-domain diversity, class/resource constraints, access, retention, repair and budget. Unmet requirements are reported, not relaxed.

Replica lifecycle: Planned -> Writing -> Verifying -> Verified. Also Degraded, Unavailable, Quarantined, DeletePending, Deleted. Verification and freshness govern durability accounting.

Migration: plan and journal; validate source; write destination; read-back verify; commit destination; reevaluate policy; retain source grace period; retire only when safe.

Scrub and validate ciphertext; quarantine corruption; repair from verified sources. Track verification, read, write and existence-check timestamps separately.

Scheduling safeguards: hysteresis, minimum residence, budget/concurrency limits, pause, dry-run, resource draining. Start with local filesystem and simulated backend. Defer erasure coding and many providers.
