-- Reverses 0001: the catalog tables and their indexes. The ledger row is removed by
-- the runner in the same transaction, and the catalog schema itself is left in place
-- because the runner owns it.
DROP TABLE IF EXISTS catalog.membership_event;
DROP TABLE IF EXISTS catalog.object_metadata;
DROP TABLE IF EXISTS catalog.object;
DROP TABLE IF EXISTS catalog.album;
DROP TABLE IF EXISTS catalog.vault;
DROP TABLE IF EXISTS catalog.family;
DROP TABLE IF EXISTS catalog.device;
DROP TABLE IF EXISTS catalog."user";
