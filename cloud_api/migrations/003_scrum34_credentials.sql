-- SCRUM-34: persistent employee identities and credential lifecycle.

BEGIN;

CREATE TABLE IF NOT EXISTS employees (
    employee_id UUID PRIMARY KEY,
    role TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT employees_role_check
        CHECK (role IN ('employee', 'admin', 'security_officer'))
);

CREATE TABLE IF NOT EXISTS employee_credentials (
    credential_id UUID PRIMARY KEY,
    employee_id UUID NOT NULL
        REFERENCES employees(employee_id) ON DELETE RESTRICT,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,

    CONSTRAINT credentials_hash_check
        CHECK (token_hash ~ '^[0-9a-f]{64}$'),

    CONSTRAINT credentials_expiry_check
        CHECK (expires_at > created_at),

    CONSTRAINT credentials_revocation_check
        CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX IF NOT EXISTS employee_credentials_owner_idx
    ON employee_credentials (employee_id);

CREATE INDEX IF NOT EXISTS employee_credentials_expiry_idx
    ON employee_credentials (expires_at)
    WHERE revoked_at IS NULL;

INSERT INTO schema_migrations (version)
VALUES ('003_scrum34_credentials')
ON CONFLICT (version) DO NOTHING;

COMMIT;
