-- spec 042: the use-by-type rules (PostgreSQL) - one entry per secret type, named by it, whose grants give use on
-- every secret of that type - in the secrets' shape: a row and its grants, MACed as theirs (spec 014).
CREATE TABLE secret_types (
    name        TEXT     NOT NULL PRIMARY KEY,
    row_id      TEXT     NOT NULL,
    type        TEXT     NOT NULL,
    provider    TEXT     NOT NULL,
    scope       TEXT     NOT NULL,
    redact_keys TEXT     NOT NULL,
    comment     TEXT     NOT NULL,
    owner       TEXT     NOT NULL,
    version     BIGINT   NOT NULL,
    created_at  BIGINT   NOT NULL,
    updated_at  BIGINT   NOT NULL,
    data_key_id TEXT     NOT NULL,
    sealed      BYTEA    NOT NULL,
    mac         BYTEA    NULL,
    dynamic     SMALLINT NOT NULL DEFAULT 0
);

CREATE TABLE secret_type_grants (
    secret    TEXT   NOT NULL REFERENCES secret_types (name) ON DELETE CASCADE,
    id        TEXT   NOT NULL,
    position  BIGINT NOT NULL,
    principal TEXT   NOT NULL,
    verbs     TEXT   NOT NULL,
    PRIMARY KEY (secret, id)
);
