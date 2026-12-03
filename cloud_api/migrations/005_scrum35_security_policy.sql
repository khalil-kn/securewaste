BEGIN;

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

INSERT INTO schema_migrations (version)
VALUES ('005_scrum35_security_policy')
ON CONFLICT DO NOTHING;

COMMIT;
