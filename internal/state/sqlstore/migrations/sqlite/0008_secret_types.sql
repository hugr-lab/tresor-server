-- spec 042: the use-by-type rules - one entry per secret type, named by it, whose grants give use on every secret
-- of that type - in the secrets' shape: a row and its grants, MACed as theirs (spec 014).
CREATE TABLE secret_types (
    name        TEXT    NOT NULL PRIMARY KEY, -- the secret type
    row_id      TEXT    NOT NULL,             -- random per create: in the params' AAD
    type        TEXT    NOT NULL,
    provider    TEXT    NOT NULL,
    scope       TEXT    NOT NULL,             -- JSON
    redact_keys TEXT    NOT NULL,             -- JSON
    comment     TEXT    NOT NULL,
    owner       TEXT    NOT NULL,
    version     INTEGER NOT NULL,             -- every write is compare-and-set on it
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    data_key_id TEXT    NOT NULL,
    sealed      BLOB    NOT NULL,             -- the params (none), AES-256-GCM under the data key
    mac         BLOB    NULL,
    dynamic     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE secret_type_grants (
    secret    TEXT    NOT NULL REFERENCES secret_types (name) ON DELETE CASCADE,
    id        TEXT    NOT NULL,
    position  INTEGER NOT NULL,
    principal TEXT    NOT NULL,
    verbs     TEXT    NOT NULL,               -- JSON
    PRIMARY KEY (secret, id)
);
