-- Migration 002: Core Watchtower schema (PRD Section 8)

CREATE TABLE projects (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  settings JSONB NOT NULL DEFAULT '{}'::jsonb,
  hmac_secret_encrypted TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE api_keys (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('pk', 'sk')),
  key_hash TEXT NOT NULL UNIQUE,
  prefix TEXT NOT NULL,
  allowed_origins TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_api_keys_project ON api_keys (project_id);

CREATE TABLE admin_users (
  id UUID PRIMARY KEY,
  project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'viewer')),
  project_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE monitored_users (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  external_uid TEXT NOT NULL,
  email TEXT,
  display_name TEXT,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  current_risk INTEGER NOT NULL DEFAULT 0 CHECK (current_risk >= 0 AND current_risk <= 100),
  current_status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (current_status IN ('ACTIVE', 'SUSPICIOUS', 'CRITICAL')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, external_uid)
);
CREATE INDEX idx_monitored_users_project_risk ON monitored_users (project_id, current_risk DESC);

CREATE TABLE devices (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  device_key TEXT NOT NULL,
  user_id UUID NOT NULL REFERENCES monitored_users(id) ON DELETE CASCADE,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  ua_browser TEXT,
  ua_os TEXT,
  ua_device_class TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, user_id, device_key)
);
CREATE INDEX idx_devices_project_user ON devices (project_id, user_id);

CREATE TABLE sessions (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  session_key TEXT NOT NULL,
  user_id UUID NOT NULL REFERENCES monitored_users(id) ON DELETE CASCADE,
  device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  started_at TIMESTAMPTZ NOT NULL,
  last_heartbeat_at TIMESTAMPTZ,
  ended_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, session_key)
);
CREATE INDEX idx_sessions_project_user ON sessions (project_id, user_id);

CREATE TABLE ip_entities (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  ip_hash TEXT NOT NULL,
  raw_ip TEXT,
  raw_ip_expires_at TIMESTAMPTZ,
  country TEXT,
  city TEXT,
  lat DOUBLE PRECISION,
  lon DOUBLE PRECISION,
  asn INTEGER,
  isp TEXT,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, ip_hash)
);
CREATE INDEX idx_ip_entities_project_hash ON ip_entities (project_id, ip_hash);

CREATE TABLE resources (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  sensitivity TEXT NOT NULL DEFAULT 'normal' CHECK (sensitivity IN ('normal', 'sensitive')),
  first_seen TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (project_id, name)
);

CREATE TABLE events (
  id UUID NOT NULL,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL,
  type TEXT NOT NULL,
  ts TIMESTAMPTZ NOT NULL,
  received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  user_id UUID REFERENCES monitored_users(id) ON DELETE SET NULL,
  session_id UUID REFERENCES sessions(id) ON DELETE SET NULL,
  device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
  ip_id UUID REFERENCES ip_entities(id) ON DELETE SET NULL,
  resource_id UUID REFERENCES resources(id) ON DELETE SET NULL,
  status TEXT CHECK (status IN ('ok', 'failed', 'denied')),
  error_code TEXT,
  meta JSONB,
  source TEXT NOT NULL CHECK (source IN ('sdk', 'extension', 'rest')),
  sdk_version TEXT,
  raw_ip TEXT,
  raw_ip_expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (id, ts),
  UNIQUE (project_id, event_id, ts)
) PARTITION BY RANGE (ts);

CREATE INDEX idx_events_project_user_ts ON events (project_id, user_id, ts);
CREATE INDEX idx_events_project_event_id ON events (project_id, event_id);
CREATE INDEX idx_events_project_ts ON events (project_id, ts);

CREATE OR REPLACE FUNCTION ensure_events_partition(target_ts TIMESTAMPTZ)
RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
  month_start TIMESTAMPTZ;
  month_end TIMESTAMPTZ;
  part_name TEXT;
BEGIN
  month_start := date_trunc('month', target_ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
  month_end := month_start + INTERVAL '1 month';
  part_name := 'events_' || to_char(month_start AT TIME ZONE 'UTC', 'YYYY_MM');

  EXECUTE format(
    'CREATE TABLE IF NOT EXISTS %I PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
    part_name,
    month_start,
    month_end
  );

  RETURN part_name;
END;
$$;

SELECT ensure_events_partition('2026-11-01T00:00:00Z'::TIMESTAMPTZ);
SELECT ensure_events_partition('2026-12-01T00:00:00Z'::TIMESTAMPTZ);
SELECT ensure_events_partition('2027-01-01T00:00:00Z'::TIMESTAMPTZ);

CREATE TABLE graph_edges (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  relation TEXT NOT NULL CHECK (
    relation IN ('MONITORS', 'HAS_SESSION', 'USES_DEVICE', 'BOUND_TO_IP', 'OBSERVED_AT', 'ACCESSED')
  ),
  src_type TEXT NOT NULL CHECK (src_type IN ('SERVER', 'USER', 'SESSION', 'DEVICE', 'IP', 'RESOURCE')),
  src_id UUID NOT NULL,
  dst_type TEXT NOT NULL CHECK (dst_type IN ('SERVER', 'USER', 'SESSION', 'DEVICE', 'IP', 'RESOURCE')),
  dst_id UUID NOT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  event_ids UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_graph_edges_project_src ON graph_edges (project_id, src_type, src_id);
CREATE INDEX idx_graph_edges_project_dst ON graph_edges (project_id, dst_type, dst_id);
CREATE INDEX idx_graph_edges_project_first_seen ON graph_edges (project_id, first_seen);

CREATE TABLE signals (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id UUID REFERENCES monitored_users(id) ON DELETE CASCADE,
  entity_type TEXT NOT NULL DEFAULT 'USER' CHECK (entity_type IN ('SERVER', 'USER', 'SESSION', 'DEVICE', 'IP', 'RESOURCE')),
  entity_id UUID,
  detector TEXT NOT NULL,
  signal_type TEXT NOT NULL,
  probability DOUBLE PRECISION NOT NULL CHECK (probability >= 0 AND probability <= 1),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  evidence JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX idx_signals_project_user_created ON signals (project_id, user_id, created_at DESC);

CREATE TABLE risk_snapshots (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES monitored_users(id) ON DELETE CASCADE,
  ts TIMESTAMPTZ NOT NULL,
  score INTEGER NOT NULL CHECK (score >= 0 AND score <= 100),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'SUSPICIOUS', 'CRITICAL')),
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_risk_snapshots_project_user_ts ON risk_snapshots (project_id, user_id, ts DESC);

CREATE TABLE alerts (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id UUID REFERENCES monitored_users(id) ON DELETE SET NULL,
  rule_or_detector TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  title TEXT NOT NULL,
  reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
  state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'investigating', 'resolved', 'false_positive')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_alerts_project_created ON alerts (project_id, created_at DESC);

CREATE TABLE baselines (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id UUID REFERENCES monitored_users(id) ON DELETE CASCADE,
  feature_name TEXT NOT NULL,
  stats JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX idx_baselines_user_unique
  ON baselines (project_id, user_id, feature_name)
  WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX idx_baselines_project_fallback_unique
  ON baselines (project_id, feature_name)
  WHERE user_id IS NULL;

CREATE TABLE webhook_endpoints (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  url TEXT NOT NULL,
  secret_encrypted TEXT NOT NULL,
  event_types TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_webhook_endpoints_project ON webhook_endpoints (project_id);

CREATE TABLE webhook_deliveries (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  endpoint_id UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
  alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  attempt INTEGER NOT NULL,
  status_code INTEGER,
  next_retry_at TIMESTAMPTZ,
  delivered_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_webhook_deliveries_project ON webhook_deliveries (project_id, created_at DESC);

CREATE TABLE reports (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  period_start TIMESTAMPTZ NOT NULL,
  period_end TIMESTAMPTZ NOT NULL,
  metrics JSONB NOT NULL,
  summary_text TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_reports_project_period ON reports (project_id, period_end DESC);

CREATE TABLE platform_audit_log (
  id UUID PRIMARY KEY,
  project_id UUID REFERENCES projects(id) ON DELETE SET NULL,
  admin_user_id UUID REFERENCES admin_users(id) ON DELETE SET NULL,
  action TEXT NOT NULL,
  detail JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_log_project_created ON platform_audit_log (project_id, created_at DESC);
