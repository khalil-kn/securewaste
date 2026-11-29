-- SCRUM-47: indexes for the paginated history and the aggregate statistics.

-- The history is read newest first, optionally restricted to one owner.
CREATE INDEX IF NOT EXISTS scan_events_event_timestamp_idx
    ON scan_events (event_timestamp DESC);

CREATE INDEX IF NOT EXISTS scan_events_employee_timestamp_idx
    ON scan_events (employee_id, event_timestamp DESC);

-- Record this migration.
INSERT INTO schema_migrations (version)
VALUES ('002_stats_history_indexes')
ON CONFLICT (version) DO NOTHING;
