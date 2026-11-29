-- SADA initial schema.
-- Every table is tenant-scoped. Application roles must never hold DELETE on
-- audit_events; the trigger below is defense in depth, not the only control.

CREATE TABLE tenants (
    tenant_id UUID PRIMARY KEY,
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE service_identities (
    identity_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    key_id TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    scopes TEXT[] NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX service_identities_tenant_idx ON service_identities(tenant_id);

CREATE TABLE tenant_policies (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    version TEXT NOT NULL,
    mass_mention_threshold INTEGER NOT NULL CHECK (mass_mention_threshold > 0),
    mass_mention_window_seconds INTEGER NOT NULL CHECK (mass_mention_window_seconds > 0),
    join_burst_threshold INTEGER NOT NULL CHECK (join_burst_threshold > 0),
    join_burst_window_seconds INTEGER NOT NULL CHECK (join_burst_window_seconds > 0),
    admin_action_threshold INTEGER NOT NULL CHECK (admin_action_threshold > 0),
    admin_action_window_seconds INTEGER NOT NULL CHECK (admin_action_window_seconds > 0),
    incident_score_threshold SMALLINT NOT NULL CHECK (incident_score_threshold BETWEEN 1 AND 100),
    alert_score_threshold SMALLINT NOT NULL CHECK (alert_score_threshold BETWEEN 1 AND 100),
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE events (
    event_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    installation_id UUID NOT NULL,
    guild_id BIGINT NOT NULL CHECK (guild_id > 0),
    event_type TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    subject_user_id BIGINT,
    actor_user_id BIGINT,
    payload JSONB NOT NULL,
    source_component TEXT NOT NULL,
    consent_version TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    body_hash TEXT NOT NULL CHECK (body_hash ~ '^[0-9a-f]{64}$'),
    evidence_status TEXT NOT NULL,
    verification_method TEXT NOT NULL,
    ingest_result JSONB,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT events_idempotency_unique UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX events_tenant_time_idx ON events(tenant_id, received_at DESC);
CREATE INDEX events_guild_time_idx ON events(tenant_id, guild_id, received_at DESC);

CREATE TABLE assessments (
    assessment_id UUID PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE REFERENCES events(event_id) ON DELETE RESTRICT,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    score SMALLINT NOT NULL CHECK (score BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    confidence TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    factors JSONB NOT NULL,
    policy_version TEXT NOT NULL,
    scorer_version TEXT NOT NULL,
    explanation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX assessments_tenant_idx ON assessments(tenant_id, created_at DESC);

CREATE TABLE incidents (
    incident_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    guild_id BIGINT NOT NULL,
    subject_user_id BIGINT,
    status TEXT NOT NULL CHECK (status IN ('open', 'acknowledged', 'closed')),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    risk_assessment_id UUID NOT NULL REFERENCES assessments(assessment_id) ON DELETE RESTRICT,
    event_count BIGINT NOT NULL CHECK (event_count > 0),
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX incidents_active_dedup_unique
    ON incidents(tenant_id, dedup_key)
    WHERE status IN ('open', 'acknowledged');
CREATE INDEX incidents_tenant_status_idx ON incidents(tenant_id, status, updated_at DESC);

CREATE TABLE incident_events (
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE RESTRICT,
    event_id UUID NOT NULL REFERENCES events(event_id) ON DELETE RESTRICT,
    observed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (incident_id, event_id)
);
CREATE INDEX incident_events_event_idx ON incident_events(tenant_id, event_id);

CREATE TABLE incident_transitions (
    transition_id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE RESTRICT,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    reason TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX incident_transitions_incident_idx ON incident_transitions(tenant_id, incident_id, transition_id);

CREATE TABLE audit_events (
    audit_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    sequence BIGSERIAL,
    actor_type TEXT NOT NULL CHECK (actor_type IN ('service_identity', 'system', 'operator')),
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    request_id TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    prev_hash TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    record_hash TEXT NOT NULL UNIQUE CHECK (record_hash ~ '^[0-9a-f]{64}$'),
    metadata JSONB NOT NULL,
    UNIQUE (tenant_id, sequence)
);
CREATE INDEX audit_events_tenant_sequence_idx ON audit_events(tenant_id, sequence);

CREATE FUNCTION sada_audit_immutable() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_append_only
BEFORE UPDATE OR DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION sada_audit_immutable();

CREATE TABLE notifications (
    notification_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    incident_id UUID NOT NULL REFERENCES incidents(incident_id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'acknowledged')),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    acknowledged_at TIMESTAMPTZ
);
CREATE INDEX notifications_pending_idx ON notifications(tenant_id, status, created_at);

CREATE TABLE intelligence_records (
    intelligence_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('domain', 'url', 'file_sha256', 'discord_user')),
    indicator_hash TEXT NOT NULL CHECK (indicator_hash ~ '^[0-9a-f]{64}$'),
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    source TEXT NOT NULL,
    provenance TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    first_seen_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, indicator_hash, provenance)
);
CREATE INDEX intelligence_lookup_idx ON intelligence_records(tenant_id, indicator_type, indicator_hash);

CREATE TABLE evidence_metadata (
    evidence_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    incident_id UUID REFERENCES incidents(incident_id) ON DELETE RESTRICT,
    media_type TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256_hex TEXT NOT NULL CHECK (sha256_hex ~ '^[0-9a-f]{64}$'),
    source_ref TEXT NOT NULL,
    access_scope TEXT NOT NULL,
    retention_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX evidence_tenant_idx ON evidence_metadata(tenant_id, created_at DESC);

CREATE TABLE evidence_verifications (
    verification_id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE RESTRICT,
    evidence_id UUID NOT NULL REFERENCES evidence_metadata(evidence_id) ON DELETE RESTRICT,
    matched BOOLEAN NOT NULL,
    checked_at TIMESTAMPTZ NOT NULL
);
