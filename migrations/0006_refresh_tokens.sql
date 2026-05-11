CREATE TABLE refresh_tokens (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    token       TEXT        UNIQUE NOT NULL,
    client_id   TEXT        NOT NULL REFERENCES clients(id),
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope       TEXT        NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX refresh_tokens_token_idx ON refresh_tokens(token);
