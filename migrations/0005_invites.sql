CREATE TABLE invites (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    token       TEXT        UNIQUE NOT NULL,
    email       TEXT,
    role        TEXT        NOT NULL DEFAULT 'member',
    created_by  UUID        NOT NULL REFERENCES users(id),
    used_by     UUID        REFERENCES users(id),
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
