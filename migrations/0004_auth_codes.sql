CREATE TABLE authorization_codes (
    code                    TEXT        PRIMARY KEY,
    client_id               TEXT        NOT NULL REFERENCES clients(id),
    user_id                 UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri            TEXT        NOT NULL,
    scope                   TEXT        NOT NULL,
    code_challenge          TEXT,
    code_challenge_method   TEXT,
    nonce                   TEXT,
    expires_at              TIMESTAMPTZ NOT NULL,
    used_at                 TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
