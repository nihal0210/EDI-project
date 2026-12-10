import type {
  AdminRole,
  AlertSeverity,
  AlertState,
  ApiKeyKind,
  EntityType,
  EventSource,
  EventStatus,
  EventType,
  ProjectSettings,
  RelationType,
  ResourceSensitivity,
  RiskStatus,
  WebhookEventType,
} from '@watchtower/shared';

export interface ProjectRow {
  id: string;
  name: string;
  settings: ProjectSettings;
  hmac_secret_encrypted: string;
  firebase_credentials_encrypted: string | null;
  created_at: Date;
}

export interface ApiKeyRow {
  id: string;
  project_id: string;
  kind: ApiKeyKind;
  key_hash: string;
  prefix: string;
  allowed_origins: string[];
  revoked_at: Date | null;
  created_at: Date;
}

export interface AdminUserRow {
  id: string;
  project_id: string | null;
  email: string;
  password_hash: string;
  role: AdminRole;
  project_ids: string[];
  created_at: Date;
}

export interface PlatformAuditLogRow {
  id: string;
  project_id: string | null;
  admin_user_id: string | null;
  action: string;
  detail: Record<string, unknown>;
  created_at: Date;
}

export interface MonitoredUserRow {
  id: string;
  project_id: string;
  external_uid: string;
  email: string | null;
  display_name: string | null;
  first_seen: Date;
  last_seen: Date;
  current_risk: number;
  current_status: RiskStatus;
  created_at: Date;
}

export interface DeviceRow {
  id: string;
  project_id: string;
  device_key: string;
  user_id: string;
  first_seen: Date;
  last_seen: Date;
  ua_browser: string | null;
  ua_os: string | null;
  ua_device_class: string | null;
  created_at: Date;
}

export interface SessionRow {
  id: string;
  project_id: string;
  session_key: string;
  user_id: string;
  device_id: string | null;
  started_at: Date;
  last_heartbeat_at: Date | null;
  ended_at: Date | null;
  created_at: Date;
}

export interface IpEntityRow {
  id: string;
  project_id: string;
  ip_hash: string;
  raw_ip: string | null;
  raw_ip_expires_at: Date | null;
  country: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  asn: number | null;
  isp: string | null;
  first_seen: Date;
  last_seen: Date;
  created_at: Date;
}

export interface ResourceRow {
  id: string;
  project_id: string;
  name: string;
  sensitivity: ResourceSensitivity;
  first_seen: Date;
  created_at: Date;
}

export interface EventRow {
  id: string;
  project_id: string;
  event_id: string;
  type: EventType;
  ts: Date;
  received_at: Date;
  user_id: string | null;
  session_id: string | null;
  device_id: string | null;
  ip_id: string | null;
  resource_id: string | null;
  status: EventStatus | null;
  error_code: string | null;
  meta: Record<string, unknown> | null;
  source: EventSource;
  sdk_version: string | null;
  raw_ip: string | null;
  raw_ip_expires_at: Date | null;
  created_at: Date;
}

export interface GraphEdgeRow {
  id: string;
  project_id: string;
  relation: RelationType;
  src_type: EntityType;
  src_id: string;
  dst_type: EntityType;
  dst_id: string;
  first_seen: Date;
  last_seen: Date;
  count: number;
  event_ids: string[];
  created_at: Date;
}

export interface SignalRow {
  id: string;
  project_id: string;
  user_id: string | null;
  entity_type: EntityType;
  entity_id: string | null;
  detector: string;
  signal_type: string;
  probability: number;
  created_at: Date;
  expires_at: Date;
  evidence: Record<string, unknown>;
}

export interface RiskReason {
  signal: string;
  detector: string;
  probability: number;
  decayed_probability: number;
  summary: string;
  evidence?: Record<string, unknown>;
}

export interface RiskSnapshotRow {
  id: string;
  project_id: string;
  user_id: string;
  ts: Date;
  score: number;
  status: RiskStatus;
  reasons: RiskReason[];
  created_at: Date;
}

export interface AlertRow {
  id: string;
  project_id: string;
  user_id: string | null;
  rule_or_detector: string;
  severity: AlertSeverity;
  title: string;
  reasons: RiskReason[];
  state: AlertState;
  created_at: Date;
  updated_at: Date;
}

export interface BaselineRow {
  id: string;
  project_id: string;
  user_id: string | null;
  feature_name: string;
  stats: Record<string, unknown>;
  created_at: Date;
  updated_at: Date;
}

export interface WebhookEndpointRow {
  id: string;
  project_id: string;
  url: string;
  secret_encrypted: string;
  event_types: WebhookEventType[];
  active: boolean;
  created_at: Date;
}

export interface WebhookDeliveryRow {
  id: string;
  project_id: string;
  endpoint_id: string;
  alert_id: string;
  attempt: number;
  status_code: number | null;
  next_retry_at: Date | null;
  delivered_at: Date | null;
  created_at: Date;
}

export interface ReportRow {
  id: string;
  project_id: string;
  period_start: Date;
  period_end: Date;
  metrics: Record<string, unknown>;
  summary_text: string;
  created_at: Date;
}
