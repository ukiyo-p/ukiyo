-- The archive catalog: identities, their references, and the membership event log.
--
-- No column here can hold media, key material, or anything derived from either.
-- Every column is one of three things: an identifier in archive_core's qualified
-- form (enforced by the CHECK regex, so a wrong-kind or unreadable identifier is
-- refused by the database), one of a closed set of discriminators, or a clock
-- value. tests/migrations.rs asserts that over information_schema.
--
-- Every identifier column is COLLATE "C": identifiers are ordered and paged by
-- byte value, the way Rust orders the strings, never by the database's locale.
-- A listing and a keyset cursor (id > $1) must agree on one order on every server.
--
-- Membership is stored only as its event log: there is no mutable "who is in this
-- family" row to drift from the history that created it.

CREATE TABLE catalog."user" (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:usr:[0-9A-Za-z_-]{1,128}$')
);

CREATE TABLE catalog.device (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:dev:[0-9A-Za-z_-]{1,128}$'),
    owner_id text COLLATE "C" NOT NULL REFERENCES catalog."user"(id)
);

CREATE TABLE catalog.family (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:fam:[0-9A-Za-z_-]{1,128}$')
);

CREATE TABLE catalog.vault (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:vlt:[0-9A-Za-z_-]{1,128}$'),
    owner_id text COLLATE "C" NOT NULL REFERENCES catalog."user"(id)
);

CREATE TABLE catalog.album (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:alb:[0-9A-Za-z_-]{1,128}$'),
    vault_id text COLLATE "C" REFERENCES catalog.vault(id),
    family_id text COLLATE "C" REFERENCES catalog.family(id),
    -- Exactly one owner context: an album is personal or shared, never both, never
    -- neither. archive_core::OwnerContext says the same in the type system.
    CHECK ((vault_id IS NULL) <> (family_id IS NULL))
);

CREATE TABLE catalog.object (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:obj:[0-9A-Za-z_-]{1,128}$'),
    album_id text COLLATE "C" NOT NULL REFERENCES catalog.album(id),
    -- A reference to the stored blob holding this object's ciphertext. The bytes
    -- live behind the storage adapters; a catalog row names them and nothing more.
    content_blob text NOT NULL CHECK (length(content_blob) BETWEEN 1 AND 1024)
);

-- Authorized metadata, one row per reference, kept in written order so a read
-- returns the list the caller stored.
CREATE TABLE catalog.object_metadata (
    object_id text COLLATE "C" NOT NULL REFERENCES catalog.object(id),
    position smallint NOT NULL CHECK (position >= 0),
    blob text NOT NULL CHECK (length(blob) BETWEEN 1 AND 1024),
    PRIMARY KEY (object_id, position)
);

CREATE TABLE catalog.membership_event (
    id text COLLATE "C" PRIMARY KEY CHECK (id ~ '^u1:evt:[0-9A-Za-z_-]{1,128}$'),
    membership_id text COLLATE "C" NOT NULL CHECK (membership_id ~ '^u1:mem:[0-9A-Za-z_-]{1,128}$'),
    family_id text COLLATE "C" NOT NULL REFERENCES catalog.family(id),
    member_id text COLLATE "C" NOT NULL REFERENCES catalog."user"(id),
    actor_id text COLLATE "C" NOT NULL REFERENCES catalog."user"(id),
    at_unix bigint NOT NULL CHECK (at_unix >= 0),
    change_kind text NOT NULL CHECK (change_kind IN ('granted', 'role_changed', 'revoked')),
    role_from text CHECK (role_from IN ('owner', 'member')),
    role_to text CHECK (role_to IN ('owner', 'member')),
    -- These columns carry exactly archive_core::MembershipChange and nothing that
    -- would let a row describe a change the domain does not have: a grant names the
    -- role it granted, a role change names two different roles, a revocation names
    -- the role it took away and no new one.
    CHECK (
        (change_kind = 'granted' AND role_from IS NULL AND role_to IS NOT NULL)
        OR (change_kind = 'role_changed' AND role_from IS NOT NULL AND role_to IS NOT NULL
            AND role_from <> role_to)
        OR (change_kind = 'revoked' AND role_from IS NOT NULL AND role_to IS NULL)
    )
);

-- The listings the boundary serves: an album's objects by identity, a user's vaults,
-- a family's log in effect order, and a member's log.
CREATE INDEX album_vault_idx ON catalog.album (vault_id, id);
CREATE INDEX album_family_idx ON catalog.album (family_id, id);
CREATE INDEX object_album_idx ON catalog.object (album_id, id);
CREATE INDEX membership_member_idx ON catalog.membership_event (member_id, at_unix, id);
CREATE INDEX membership_family_idx ON catalog.membership_event (family_id, at_unix, id);
