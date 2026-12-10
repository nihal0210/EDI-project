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
import type {
  AdminUserRow,
  AlertRow,
  ApiKeyRow,
  BaselineRow,
  DeviceRow,
  EventRow,
  GraphEdgeRow,
  IpEntityRow,
  MonitoredUserRow,
  PlatformAuditLogRow,
  ProjectRow,
  ReportRow,
  ResourceRow,
  RiskReason,
  RiskSnapshotRow,
  SessionRow,
  SignalRow,
  WebhookDeliveryRow,
  WebhookEndpointRow,
} from './types.js';

export interface ProjectsRepository {
  createProject(input: {
    id?: string;
    name: string;
    settings: ProjectSettings;
    hmac_secret_encrypted: string;
    firebase_credentials_encrypted?: string | null;
  }): Promise<ProjectRow>;
  getProjectById(projectId: string): Promise<ProjectRow | null>;
  listProjects(): Promise<ProjectRow[]>;
  updateProjectSettings(projectId: string, settings: ProjectSettings): Promise<ProjectRow | null>;
  updateProjectFirebaseCredentials(
    projectId: string,
    encryptedCredentials: string | null,
  ): Promise<ProjectRow | null>;

  createApiKey(input: {
    id?: string;
    project_id: string;
    kind: ApiKeyKind;
    key_hash: string;
    prefix: string;
    allowed_origins?: string[];
  }): Promise<ApiKeyRow>;
  listApiKeys(projectId: string): Promise<ApiKeyRow[]>;
  findApiKeyByHash(keyHash: string): Promise<ApiKeyRow | null>;
  revokeApiKey(projectId: string, keyId: string, revokedAt?: Date): Promise<ApiKeyRow | null>;

  createAdminUser(input: {
    id?: string;
    project_id?: string | null;
    email: string;
    password_hash: string;
    role: AdminRole;
    project_ids: string[];
  }): Promise<AdminUserRow>;
  findAdminUserByEmail(email: string): Promise<AdminUserRow | null>;
  listAdminUsersByProject(projectId: string): Promise<AdminUserRow[]>;
  updateAdminUserProjects(adminId: string, projectIds: string[]): Promise<AdminUserRow | null>;

  appendAuditLog(input: {
    id?: string;
    project_id: string | null;
    admin_user_id: string | null;
    action: string;
    detail?: Record<string, unknown>;
  }): Promise<PlatformAuditLogRow>;
  listAuditLogs(projectId: string, limit?: number): Promise<PlatformAuditLogRow[]>;
}

export interface EntitiesRepository {
  upsertMonitoredUser(input: {
    id?: string;
    project_id: string;
    external_uid: string;
    email?: string | null;
    display_name?: string | null;
    seen_at: Date;
  }): Promise<MonitoredUserRow>;
  getMonitoredUserById(projectId: string, userId: string): Promise<MonitoredUserRow | null>;
  getMonitoredUserByExternalUid(
    projectId: string,
    externalUid: string,
  ): Promise<MonitoredUserRow | null>;
  listMonitoredUsers(projectId: string): Promise<MonitoredUserRow[]>;
  updateMonitoredUserRisk(
    projectId: string,
    userId: string,
    risk: number,
    status: RiskStatus,
  ): Promise<MonitoredUserRow | null>;

  upsertDevice(input: {
    id?: string;
    project_id: string;
    device_key: string;
    user_id: string;
    seen_at: Date;
    ua_browser?: string | null;
    ua_os?: string | null;
    ua_device_class?: string | null;
  }): Promise<DeviceRow>;
  getDeviceByKey(projectId: string, userId: string, deviceKey: string): Promise<DeviceRow | null>;
  listDevices(projectId: string): Promise<DeviceRow[]>;
  listDevicesByUser(projectId: string, userId: string): Promise<DeviceRow[]>;

  upsertSession(input: {
    id?: string;
    project_id: string;
    session_key: string;
    user_id: string;
    device_id?: string | null;
    started_at: Date;
    last_heartbeat_at?: Date | null;
    ended_at?: Date | null;
  }): Promise<SessionRow>;
  getSessionByKey(projectId: string, sessionKey: string): Promise<SessionRow | null>;
  listSessions(projectId: string): Promise<SessionRow[]>;
  listSessionsByUser(projectId: string, userId: string): Promise<SessionRow[]>;

  upsertIpEntity(input: {
    id?: string;
    project_id: string;
    ip_hash: string;
    raw_ip?: string | null;
    raw_ip_expires_at?: Date | null;
    country?: string | null;
    city?: string | null;
    lat?: number | null;
    lon?: number | null;
    asn?: number | null;
    isp?: string | null;
    seen_at: Date;
  }): Promise<IpEntityRow>;
  getIpEntityByHash(projectId: string, ipHash: string): Promise<IpEntityRow | null>;
  listIpEntities(projectId: string): Promise<IpEntityRow[]>;

  upsertResource(input: {
    id?: string;
    project_id: string;
    name: string;
    sensitivity?: ResourceSensitivity;
    seen_at: Date;
  }): Promise<ResourceRow>;
  getResourceByName(projectId: string, name: string): Promise<ResourceRow | null>;
  listResources(projectId: string): Promise<ResourceRow[]>;
  purgeExpiredRawIps(projectId: string, asOf: Date): Promise<number>;
}

export interface InsertEventInput {
  id?: string;
  project_id: string;
  event_id: string;
  type: EventType;
  ts: Date;
  received_at?: Date;
  user_id?: string | null;
  session_id?: string | null;
  device_id?: string | null;
  ip_id?: string | null;
  resource_id?: string | null;
  status?: EventStatus | null;
  error_code?: string | null;
  meta?: Record<string, unknown> | null;
  source: EventSource;
  sdk_version?: string | null;
  raw_ip?: string | null;
  raw_ip_expires_at?: Date | null;
}

export interface InsertEventResult {
  inserted: boolean;
  duplicate: boolean;
  event: EventRow;
}

export interface EventsRepository {
  ensurePartition(ts: Date): Promise<string>;
  insertEvent(input: InsertEventInput): Promise<InsertEventResult>;
  getEventById(projectId: string, id: string): Promise<EventRow | null>;
  getEventByEventId(projectId: string, eventId: string): Promise<EventRow | null>;
  listEvents(
    projectId: string,
    filter?: {
      user_id?: string;
      ip_id?: string;
      type?: EventType;
      from?: Date;
      to?: Date;
      limit?: number;
    },
  ): Promise<EventRow[]>;
  countEventsByType(projectId: string): Promise<Record<string, number>>;
  purgeExpiredRawIps(projectId: string, asOf: Date): Promise<number>;
  purgeExpiredEvents(projectId: string, olderThan: Date): Promise<number>;
}

export interface GraphRepository {
  upsertEdge(input: {
    id?: string;
    project_id: string;
    relation: RelationType;
    src_type: EntityType;
    src_id: string;
    dst_type: EntityType;
    dst_id: string;
    seen_at: Date;
    event_id: string;
  }): Promise<GraphEdgeRow>;
  listEdges(
    projectId: string,
    filter?: { at?: Date; src_id?: string; dst_id?: string },
  ): Promise<GraphEdgeRow[]>;
}

export interface DetectionRepository {
  insertSignal(input: {
    id?: string;
    project_id: string;
    user_id?: string | null;
    entity_type?: EntityType;
    entity_id?: string | null;
    detector: string;
    signal_type: string;
    probability: number;
    created_at?: Date;
    expires_at: Date;
    evidence?: Record<string, unknown>;
  }): Promise<SignalRow>;
  listActiveSignals(
    projectId: string,
    userId: string,
    asOf: Date,
    maxAgeMinutes: number,
  ): Promise<SignalRow[]>;
  listSignals(projectId: string, userId?: string): Promise<SignalRow[]>;

  insertRiskSnapshot(input: {
    id?: string;
    project_id: string;
    user_id: string;
    ts: Date;
    score: number;
    status: RiskStatus;
    reasons: RiskReason[];
  }): Promise<RiskSnapshotRow>;
  listRiskSnapshots(projectId: string, userId: string, limit?: number): Promise<RiskSnapshotRow[]>;
  listLatestRiskSnapshotsAt(projectId: string, at: Date): Promise<RiskSnapshotRow[]>;

  createAlert(input: {
    id?: string;
    project_id: string;
    user_id?: string | null;
    rule_or_detector: string;
    severity: AlertSeverity;
    title: string;
    reasons: RiskReason[];
    state?: AlertState;
    created_at?: Date;
  }): Promise<AlertRow>;
  getAlertById(projectId: string, alertId: string): Promise<AlertRow | null>;
  listAlerts(
    projectId: string,
    filter?: { state?: AlertState; severity?: AlertSeverity; user_id?: string; at?: Date },
  ): Promise<AlertRow[]>;
  updateAlertState(
    projectId: string,
    alertId: string,
    state: AlertState,
    updatedAt?: Date,
  ): Promise<AlertRow | null>;

  upsertBaseline(input: {
    id?: string;
    project_id: string;
    user_id: string | null;
    feature_name: string;
    stats: Record<string, unknown>;
    updated_at?: Date;
  }): Promise<BaselineRow>;
  getBaseline(
    projectId: string,
    userId: string | null,
    featureName: string,
  ): Promise<BaselineRow | null>;
}

export interface ResponseAndReportsRepository {
  createWebhookEndpoint(input: {
    id?: string;
    project_id: string;
    url: string;
    secret_encrypted: string;
    event_types: WebhookEventType[];
    active?: boolean;
  }): Promise<WebhookEndpointRow>;
  listWebhookEndpoints(projectId: string): Promise<WebhookEndpointRow[]>;

  recordWebhookDelivery(input: {
    id?: string;
    project_id: string;
    endpoint_id: string;
    alert_id: string;
    attempt: number;
    status_code?: number | null;
    next_retry_at?: Date | null;
    delivered_at?: Date | null;
  }): Promise<WebhookDeliveryRow>;
  listWebhookDeliveries(projectId: string, alertId?: string): Promise<WebhookDeliveryRow[]>;

  createReport(input: {
    id?: string;
    project_id: string;
    period_start: Date;
    period_end: Date;
    metrics: Record<string, unknown>;
    summary_text: string;
  }): Promise<ReportRow>;
  listReports(projectId: string): Promise<ReportRow[]>;
}

export interface RepositoryRegistry {
  projects: ProjectsRepository;
  entities: EntitiesRepository;
  events: EventsRepository;
  graph: GraphRepository;
  detection: DetectionRepository;
  responseAndReports: ResponseAndReportsRepository;
}
