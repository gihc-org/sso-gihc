CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE users (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT        UNIQUE NOT NULL,
    display_name    TEXT,
    password_hash   TEXT        NOT NULL,
    role            TEXT        NOT NULL DEFAULT 'member',
    email_verified  BOOLEAN     NOT NULL DEFAULT FALSE,
    invited_by      UUID        REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
