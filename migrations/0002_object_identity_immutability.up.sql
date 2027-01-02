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

-- The metadata set is written with its object. An INSERT for an object committed
-- in an earlier transaction would extend the authorized set after the fact, so it
-- is refused; the object row's xmin tells whether it was written by this transaction.
CREATE FUNCTION catalog.reject_metadata_append() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM catalog.object
        WHERE id = NEW.object_id AND xmin = pg_current_xact_id()::xid
    ) THEN
        RAISE EXCEPTION 'catalog % set is closed once its object is written', TG_TABLE_NAME
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER object_metadata_set_closed
    BEFORE INSERT ON catalog.object_metadata
    FOR EACH ROW EXECUTE FUNCTION catalog.reject_metadata_append();
