# Initial Threat Model

Assets: encrypted media, keys, recovery material, membership data, metadata, replica inventory and integrity records.

Threats: device/disk failure, NAS/site loss, provider outage/account loss, accidental deletion, ransomware, compromised operator, unauthorized device/account access, silent corruption, application defects, migration mistakes and members retaining previously obtained data.

Goals: minimize plaintext exposure; avoid single-copy destructive operations; detect and repair corruption; diversify dependencies; enable auditable recovery; state limitations clearly.

Incomplete: review supply chain, malicious updates, key compromise, metadata, client compromise and recovery flows as implementation evolves.
