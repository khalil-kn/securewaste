BEGIN;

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

INSERT INTO schema_migrations (version)
VALUES ('004_scrum36_audit')
ON CONFLICT (version) DO NOTHING;

COMMIT;
