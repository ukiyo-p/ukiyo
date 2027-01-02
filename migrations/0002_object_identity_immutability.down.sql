-- Reverses 0002: the immutability triggers and their functions.
DROP TRIGGER IF EXISTS object_identity_immutable ON catalog.object;
DROP TRIGGER IF EXISTS object_metadata_identity_immutable ON catalog.object_metadata;
DROP TRIGGER IF EXISTS object_metadata_set_closed ON catalog.object_metadata;
DROP FUNCTION IF EXISTS catalog.reject_object_rewrite();
DROP FUNCTION IF EXISTS catalog.reject_metadata_append();
