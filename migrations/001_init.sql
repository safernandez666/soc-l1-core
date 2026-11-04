-- Core Runtime Audit Trail Schema
CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    incident_id VARCHAR(32) NOT NULL,
    agent VARCHAR(32) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    details JSONB DEFAULT '{}',
    severity VARCHAR(16) DEFAULT 'INFO',
    source VARCHAR(32) DEFAULT 'unknown',
    dry_run BOOLEAN DEFAULT true
);

CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_events(incident_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);

-- Runtime Configuration Overrides (UI-editable)
CREATE TABLE IF NOT EXISTS runtime_config (
    key VARCHAR(128) PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by VARCHAR(128) DEFAULT 'system'
);
