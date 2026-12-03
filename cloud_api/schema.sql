-- SCRUM-27/45: schema for the scan_events table of the SecureWaste cloud metadata API.
--
-- Privacy invariant: this table holds metadata only. There is no column for raw text, extracted
-- text, documents, filenames, file paths, findings, snippets or matched values, and the test
-- suite fails if one is ever added. The local scanner (securewaste/) sends counts, never content.
--
-- SCRUM-45 changes:
--   * risk is OPTIONAL (nullable). Overall risk assessment is deferred to Sprint 4 (SCRUM-46);
--     never fabricate a value when it is absent.
--   * employee_id is OPTIONAL (nullable) and populated server-side from verified authentication.
--     Historic rows without identity stay NULL (unattributed/unknown state).
--
-- The script is idempotent: running it again on an existing database changes nothing.

CREATE TABLE IF NOT EXISTS scan_events (
    event_id        UUID        PRIMARY KEY,
    event_timestamp TIMESTAMPTZ NOT NULL,
    classification  TEXT        NOT NULL,
    risk            TEXT        NULL,
    employee_id     UUID        NULL,
    email_count     INTEGER     NOT NULL DEFAULT 0,
    phone_count     INTEGER     NOT NULL DEFAULT 0,
    keyword_count   INTEGER     NOT NULL DEFAULT 0,
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT scan_events_classification_check
        CHECK (classification IN ('Public', 'Internal', 'Confidential', 'Highly Confidential')),
    CONSTRAINT scan_events_risk_check
        CHECK (risk IS NULL OR risk IN ('Low', 'Medium', 'High')),
    CONSTRAINT scan_events_email_count_check CHECK (email_count >= 0),
    CONSTRAINT scan_events_phone_count_check CHECK (phone_count >= 0),
    CONSTRAINT scan_events_keyword_count_check CHECK (keyword_count >= 0)
);

-- The dashboard reads recent events first.
CREATE INDEX IF NOT EXISTS scan_events_received_at_idx ON scan_events (received_at DESC);

-- Owner-scoped reads and investigations.
CREATE INDEX IF NOT EXISTS scan_events_employee_id_idx ON scan_events (employee_id);

-- The paginated history is read newest first, optionally restricted to one owner.
CREATE INDEX IF NOT EXISTS scan_events_event_timestamp_idx
    ON scan_events (event_timestamp DESC);
CREATE INDEX IF NOT EXISTS scan_events_employee_timestamp_idx
    ON scan_events (employee_id, event_timestamp DESC);
-- SCRUM-34: persistent employee identities and hashed credentials.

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

-- SCRUM-36: persistent security audit trail.

CREATE TABLE IF NOT EXISTS security_audit_events (
    audit_id UUID PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    actor_id UUID,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    correlation_id UUID NOT NULL,

    CONSTRAINT audit_action_check CHECK (
        action IN (
            'authentication',
            'scan.sync',
            'scan.read',
            'scan.history.read',
            'scan.stats.read',
            'employee.create',
            'employee.read',
            'employee.role.change',
            'employee.deactivate',
            'credential.issue',
            'credential.list',
            'credential.rotate',
            'credential.revoke',
            'audit.read',
            'policy.read',
            'policy.update',
            'admin.bootstrap',
            'credential.migrate'
        )
    ),

    CONSTRAINT audit_outcome_check CHECK (
        outcome IN ('success', 'failure', 'denied')
    )
);

CREATE INDEX IF NOT EXISTS security_audit_time_idx
    ON security_audit_events (occurred_at DESC, audit_id DESC);

CREATE INDEX IF NOT EXISTS security_audit_actor_idx
    ON security_audit_events (actor_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS security_audit_correlation_idx
    ON security_audit_events (correlation_id);

-- SCRUM-35: versioned security policies.

CREATE TABLE IF NOT EXISTS security_policies (
    version INTEGER PRIMARY KEY,
    schema_version INTEGER NOT NULL DEFAULT 1,
    policy JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    created_by UUID NOT NULL REFERENCES employees(employee_id),

    CONSTRAINT policy_version_check
        CHECK (version >= 1),

    CONSTRAINT policy_schema_version_check
        CHECK (schema_version = 1),

    CONSTRAINT policy_object_check
        CHECK (jsonb_typeof(policy) = 'object'),

    CONSTRAINT policy_size_check
        CHECK (octet_length(policy::text) <= 8192)
);
