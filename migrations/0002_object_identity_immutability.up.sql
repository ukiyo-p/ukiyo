-- Object identities are immutable once written, as docs/architecture/data-model.md
-- requires. catalog_postgres refuses a rewrite, and this trigger makes that hold for
-- every other writer too, so no client can re-point a written identity at different
-- content, a different album, or a different metadata set.
--
-- Removing a row stays allowed: the janitor (#87) retires archive content, and
-- retirement is not a rewrite.

CREATE FUNCTION catalog.reject_object_rewrite() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'catalog % row is immutable once written', TG_TABLE_NAME
        USING ERRCODE = 'check_violation';
END;
$$;

CREATE TRIGGER object_identity_immutable
    BEFORE UPDATE ON catalog.object
    FOR EACH ROW EXECUTE FUNCTION catalog.reject_object_rewrite();

CREATE TRIGGER object_metadata_identity_immutable
    BEFORE UPDATE ON catalog.object_metadata
    FOR EACH ROW EXECUTE FUNCTION catalog.reject_object_rewrite();
