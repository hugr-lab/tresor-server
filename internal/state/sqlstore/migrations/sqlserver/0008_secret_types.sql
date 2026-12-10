-- spec 042: the use-by-type rules (SQL Server, Azure SQL) - one entry per secret type, named by it, whose grants
-- give use on every secret of that type - in the secrets' shape: a row and its grants, MACed as theirs (spec 014).
CREATE TABLE secret_types (
    name        NVARCHAR(450)  COLLATE Latin1_General_100_BIN2 NOT NULL PRIMARY KEY,
    row_id      NVARCHAR(64)   COLLATE Latin1_General_100_BIN2 NOT NULL,
    type        NVARCHAR(MAX)  NOT NULL,
    provider    NVARCHAR(MAX)  NOT NULL,
    scope       NVARCHAR(MAX)  NOT NULL,
    redact_keys NVARCHAR(MAX)  NOT NULL,
    comment     NVARCHAR(MAX)  NOT NULL,
    owner       NVARCHAR(MAX)  NOT NULL,
    version     BIGINT         NOT NULL,
    created_at  BIGINT         NOT NULL,
    updated_at  BIGINT         NOT NULL,
    data_key_id NVARCHAR(64)   COLLATE Latin1_General_100_BIN2 NOT NULL,
    sealed      VARBINARY(MAX) NOT NULL,
    mac         VARBINARY(64)  NULL,
    dynamic     SMALLINT       NOT NULL DEFAULT 0
);

CREATE TABLE secret_type_grants (
    secret    NVARCHAR(450) COLLATE Latin1_General_100_BIN2 NOT NULL REFERENCES secret_types (name) ON DELETE CASCADE,
    id        NVARCHAR(400) COLLATE Latin1_General_100_BIN2 NOT NULL,
    position  BIGINT        NOT NULL,
    principal NVARCHAR(MAX) NOT NULL,
    verbs     NVARCHAR(MAX) NOT NULL,
    PRIMARY KEY NONCLUSTERED (secret, id)     -- 1700 bytes; a clustered key holds 900
);
