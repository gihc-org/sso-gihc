CREATE TABLE clients (
    id              TEXT        PRIMARY KEY,
    secret_hash     TEXT,
    name            TEXT        NOT NULL,
    redirect_uris   TEXT[]      NOT NULL,
    allowed_scopes  TEXT[]      NOT NULL DEFAULT '{openid,profile,email}',
    is_public       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
