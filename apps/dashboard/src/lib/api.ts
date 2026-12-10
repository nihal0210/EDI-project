import type {
  AlertSeverity,
  AlertState,
  ApiKeyKind,
  EntityType,
  ProjectSettings,
  RelationType,
  RiskStatus,
  WebhookEventType,
} from '@watchtower/shared';

export interface AdminUserDto {
  id: string;
  email: string;
  role: string;
  project_ids: string[];
}

export interface ProjectSummaryDto {
  id: string;
  name: string;
  settings?: ProjectSettings;
  created_at: string;
}

export interface ApiKeyDto {
  id: string;
  kind: ApiKeyKind;
  prefix: string;
  allowed_origins: string[];
  revoked_at: string | null;
  created_at: string;
}

export interface RiskReasonDto {
  signal: string;
  detector: string;
  probability: number;
  decayed_probability: number;
  summary: string;
}

export interface OverviewResponseDto {
  project_id: string;
  connected: boolean;
  total_events: number;
  active_users_now: number;
  events_per_minute: number;
  open_alerts_by_severity: Record<AlertSeverity, number>;
  risk_distribution: Record<RiskStatus, number>;
  login_success_rate: number;
  top_risky_users: Array<{
    id: string;
    external_uid: string;
    current_risk: number;
    current_status: RiskStatus;
    last_seen: string;
  }>;
  event_series: Array<{ ts: string; count: number }>;
}

export interface GraphNodeDto {
  id: string;
  type: EntityType;
  label: string;
  risk?: number;
  status?: RiskStatus;
  meta?: Record<string, unknown>;
}

export interface GraphEdgeDto {
  id: string;
  source?: string;
  target?: string;
  src?: string;
  dst?: string;
  relation: RelationType;
  first_seen: string;
  last_seen: string;
  count: number;
}

export function getEdgeEndpoints(edge: GraphEdgeDto): { src: string; dst: string } {
  return {
    src: edge.source ?? edge.src ?? '',
    dst: edge.target ?? edge.dst ?? '',
  };
}

export interface GraphResponseDto {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  capped: boolean;
  timeline_bounds: { min_ts: string; max_ts: string } | null;
}

export interface UserSummaryDto {
  id: string;
  external_uid: string;
  first_seen: string;
  last_seen: string;
  current_risk: number;
  current_status: RiskStatus;
  device_count: number;
}

export interface UserInvestigationDto {
  user: {
    id: string;
    external_uid: string;
    first_seen: string;
    last_seen: string;
    current_risk: number;
    current_status: RiskStatus;
  };
  reasons: RiskReasonDto[];
  devices: Array<{
    id: string;
    device_key: string;
    first_seen: string;
    last_seen: string;
    ua_browser: string | null;
    ua_os: string | null;
    ua_device_class: string | null;
    last_city: string | null;
    last_country: string | null;
    last_asn: number | null;
  }>;
  locations: Array<{
    id: string;
    country: string | null;
    city: string | null;
    lat: number | null;
    lon: number | null;
    asn: number | null;
    isp: string | null;
    last_seen: string;
  }>;
  resources: Array<{
    id: string;
    name: string;
    sensitivity: string;
    first_seen: string;
  }>;
  events: Array<{
    id: string;
    event_id: string;
    type: string;
    ts: string;
    status: string | null;
    error_code: string | null;
    resource: string | null;
    city: string | null;
    source: string;
  }>;
  sessions: Array<{
    id: string;
    session_key: string;
    started_at: string;
    ended_at: string | null;
  }>;
  alerts: Array<{
    id: string;
    rule_or_detector: string;
    severity: AlertSeverity;
    title: string;
    state: AlertState;
    reasons: RiskReasonDto[];
    plain_summary?: string;
    created_at: string;
  }>;
  blast_radius: {
    nodes: GraphNodeDto[];
    edges_count: number;
  };
}

export interface AlertItemDto {
  id: string;
  project_id: string;
  user_id: string | null;
  external_uid: string | null;
  current_risk: number;
  rule_or_detector: string;
  severity: AlertSeverity;
  title: string;
  reasons: RiskReasonDto[];
  state: AlertState;
  created_at: string;
  updated_at: string;
}

export interface WebhookItemDto {
  id: string;
  url: string;
  event_types: WebhookEventType[];
  active: boolean;
  created_at: string;
}

export interface WritebackStatusDto {
  writeback_enabled: boolean;
  writeback_firebase_project_id: string | null;
  credentials_status: {
    configured: boolean;
    mode: 'project_credentials' | 'env_service_account' | 'emulator' | 'unconfigured';
    firebase_project_id: string | null;
    client_email: string | null;
  };
}

export interface ContentProtectionResponseDto {
  device_limit: number | null;
  automation_user_agents: string[];
  sharing_suspects: Array<{
    user_id: string;
    external_uid: string;
    current_risk: number;
    current_status: RiskStatus;
    sharing_score: number;
    features: {
      f_sim_far: number;
      f_devices: number;
      f_offhome: number;
      f_churn: number;
      f_clusters: number;
    };
    involved_devices: string[];
    device_count: number;
    detected_at: string;
  }>;
  scraping_alerts: Array<{
    id: string;
    user_id: string | null;
    external_uid: string | null;
    rule_or_detector: string;
    severity: AlertSeverity;
    title: string;
    state: AlertState;
    reasons: RiskReasonDto[];
    created_at: string;
  }>;
  user_devices: Array<{
    user_id: string;
    external_uid: string;
    current_risk: number;
    current_status: RiskStatus;
    devices: Array<{
      id: string;
      device_key: string;
      ua_browser: string | null;
      ua_os: string | null;
      ua_device_class: string | null;
      first_seen: string;
      last_seen: string;
    }>;
  }>;
}

export interface WeeklyReportDto {
  id: string;
  project_id: string;
  period_start: string;
  period_end: string;
  metrics: {
    active_users: number;
    new_users: number;
    login_success_count: number;
    login_failed_count: number;
    login_failure_rate: number;
    peak_hours: number[][];
    peak_hour_utc: number | null;
    top_countries: Array<{ country: string; count: number }>;
    device_mix: Array<{ device_class: string; count: number }>;
    new_device_trend: Array<{ day: string; count: number }>;
    alerts_by_type: Record<string, number>;
    top_risky_users: Array<{
      user_id: string;
      external_uid: string;
      current_risk: number;
      current_status: string;
    }>;
    content_most_accessed: Array<{ resource: string; count: number }>;
  };
  summary_text: string;
  created_at: string;
}

export type RealtimeWsEvent =
  | {
      type: 'graph_update';
      project_id: string;
      nodes: GraphNodeDto[];
      edges: GraphEdgeDto[];
    }
  | {
      type: 'risk_update';
      project_id: string;
      user: string;
      score: number;
      status: RiskStatus;
      reasons: RiskReasonDto[];
    }
  | {
      type: 'alert_created';
      project_id: string;
      alert: AlertItemDto;
    }
  | {
      type: 'alert_updated';
      project_id: string;
      alert: AlertItemDto;
    };

export class ApiError extends Error {
  public constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit & { projectId?: string } = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (options.projectId) {
    headers.set('x-project-id', options.projectId);
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    let msg = `Request failed (${String(res.status)})`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) msg = body.error;
    } catch {
      // ignore non-JSON error body
    }
    throw new ApiError(res.status, msg);
  }

  return (await res.json()) as T;
}

export const dashboardApi = {
  me(): Promise<{ admin: AdminUserDto; projects: ProjectSummaryDto[] }> {
    return requestJson('/api/auth/me');
  },

  login(
    email: string,
    password: string,
  ): Promise<{ admin: AdminUserDto; projects: ProjectSummaryDto[] }> {
    return requestJson('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
  },

  logout(): Promise<{ ok: boolean }> {
    return requestJson('/api/auth/logout', { method: 'POST' });
  },

  listProjects(): Promise<{ projects: ProjectSummaryDto[] }> {
    return requestJson('/api/projects');
  },

  createProject(name: string): Promise<{
    project: ProjectSummaryDto;
    keys: { pk: string; sk: string };
  }> {
    return requestJson('/api/projects', {
      method: 'POST',
      body: JSON.stringify({ name }),
    });
  },

  listKeys(projectId: string): Promise<{ keys: ApiKeyDto[] }> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/keys`);
  },

  createKey(
    projectId: string,
    kind: ApiKeyKind,
    allowedOrigins: string[],
  ): Promise<{ key: ApiKeyDto; raw_key: string }> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/keys`, {
      method: 'POST',
      body: JSON.stringify({
        kind,
        allowed_origins: allowedOrigins.length > 0 ? allowedOrigins : undefined,
      }),
    });
  },

  revokeKey(projectId: string, keyId: string): Promise<{ ok: boolean; id: string }> {
    return requestJson(`/api/keys/${encodeURIComponent(keyId)}`, {
      method: 'DELETE',
      projectId,
    });
  },

  getSettings(projectId: string): Promise<{ settings: ProjectSettings }> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/settings`);
  },

  updateSettings(
    projectId: string,
    settings: ProjectSettings,
  ): Promise<{ settings: ProjectSettings }> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/settings`, {
      method: 'PUT',
      body: JSON.stringify(settings),
    });
  },

  getOverview(projectId: string): Promise<OverviewResponseDto> {
    return requestJson('/api/overview', { projectId });
  },

  getGraph(
    projectId: string,
    params: {
      at?: string;
      user?: string;
      min_risk?: number;
      entity_types?: EntityType[];
      expand?: string;
      depth?: number;
    } = {},
  ): Promise<GraphResponseDto> {
    const search = new URLSearchParams();
    if (params.at) search.set('at', params.at);
    if (params.user) search.set('user', params.user);
    if (params.min_risk !== undefined) search.set('min_risk', String(params.min_risk));
    if (params.entity_types && params.entity_types.length > 0) {
      search.set('entity_types', params.entity_types.join(','));
    }
    if (params.expand) search.set('expand', params.expand);
    if (params.depth !== undefined) search.set('depth', String(params.depth));
    const qs = search.toString();
    return requestJson(`/api/graph${qs ? `?${qs}` : ''}`, { projectId });
  },

  listUsers(
    projectId: string,
    query?: string,
    status?: RiskStatus,
  ): Promise<{ users: UserSummaryDto[] }> {
    const search = new URLSearchParams();
    if (query) search.set('q', query);
    if (status) search.set('status', status);
    const qs = search.toString();
    return requestJson(`/api/users${qs ? `?${qs}` : ''}`, { projectId });
  },

  getUserDetail(projectId: string, userIdOrUid: string): Promise<UserInvestigationDto> {
    return requestJson(`/api/users/${encodeURIComponent(userIdOrUid)}`, { projectId });
  },

  listAlerts(
    projectId: string,
    filters: { state?: AlertState; severity?: AlertSeverity } = {},
  ): Promise<{ alerts: AlertItemDto[] }> {
    const search = new URLSearchParams();
    if (filters.state) search.set('state', filters.state);
    if (filters.severity) search.set('severity', filters.severity);
    const qs = search.toString();
    return requestJson(`/api/alerts${qs ? `?${qs}` : ''}`, { projectId });
  },

  getContentProtection(projectId: string): Promise<ContentProtectionResponseDto> {
    return requestJson('/api/content-protection', { projectId });
  },

  listReports(projectId: string): Promise<{ reports: WeeklyReportDto[] }> {
    return requestJson('/api/reports', { projectId });
  },

  generateReport(projectId: string, periodDays = 7): Promise<{ report: WeeklyReportDto }> {
    return requestJson('/api/reports/generate', {
      method: 'POST',
      projectId,
      body: JSON.stringify({ period_days: periodDays }),
    });
  },

  updateAlertState(
    projectId: string,
    alertId: string,
    state: AlertState,
  ): Promise<{ alert: AlertItemDto }> {
    return requestJson(`/api/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      projectId,
      body: JSON.stringify({ state }),
    });
  },

  listWebhooks(projectId: string): Promise<{ webhooks: WebhookItemDto[] }> {
    return requestJson('/api/webhooks', { projectId });
  },

  createWebhook(
    projectId: string,
    input: { url: string; event_types: WebhookEventType[]; secret?: string },
  ): Promise<{ webhook: WebhookItemDto; secret: string }> {
    return requestJson('/api/webhooks', {
      method: 'POST',
      projectId,
      body: JSON.stringify(input),
    });
  },

  testWebhook(projectId: string, webhookId: string): Promise<{ ok: boolean }> {
    return requestJson(`/api/webhooks/${encodeURIComponent(webhookId)}/test`, {
      method: 'POST',
      projectId,
    });
  },

  getWritebackStatus(projectId: string): Promise<WritebackStatusDto> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/writeback`, { projectId });
  },

  setWritebackCredentials(
    projectId: string,
    input: { service_account_json?: string; firebase_project_id?: string | null },
  ): Promise<WritebackStatusDto> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/writeback-credentials`, {
      method: 'PUT',
      projectId,
      body: JSON.stringify(input),
    });
  },

  clearWritebackCredentials(projectId: string): Promise<WritebackStatusDto> {
    return requestJson(`/api/projects/${encodeURIComponent(projectId)}/writeback-credentials`, {
      method: 'DELETE',
      projectId,
    });
  },

  revokeUserSessions(
    projectId: string,
    userId: string,
  ): Promise<{ ok: boolean; user_id: string; revoked_before: string }> {
    return requestJson('/api/actions/revoke-sessions', {
      method: 'POST',
      projectId,
      body: JSON.stringify({ user_id: userId }),
    });
  },

  setUserCustomClaim(
    projectId: string,
    userId: string,
    claims: Record<string, string | number | boolean | null>,
  ): Promise<{ ok: boolean; user_id: string; claims: Record<string, unknown> }> {
    return requestJson('/api/actions/custom-claim', {
      method: 'POST',
      projectId,
      body: JSON.stringify({ user_id: userId, claims }),
    });
  },

  disableUser(
    projectId: string,
    userId: string,
  ): Promise<{ ok: boolean; user_id: string; disabled: boolean }> {
    return requestJson('/api/actions/disable-user', {
      method: 'POST',
      projectId,
      body: JSON.stringify({ user_id: userId }),
    });
  },
};

export function connectProjectWebSocket(
  projectId: string,
  onEvent: (event: RealtimeWsEvent) => void,
  onStatusChange?: (connected: boolean) => void,
): () => void {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${protocol}//${window.location.host}/ws?project_id=${encodeURIComponent(projectId)}`;
  let closedByCaller = false;
  let reconnectTimer: number | undefined;
  let ws: WebSocket | null = null;

  const connect = () => {
    if (closedByCaller) return;
    ws = new WebSocket(url);
    ws.onopen = () => {
      onStatusChange?.(true);
    };
    ws.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(String(msg.data)) as RealtimeWsEvent;
        onEvent(parsed);
      } catch {
        // ignore malformed WS frames
      }
    };
    ws.onclose = () => {
      onStatusChange?.(false);
      if (!closedByCaller) {
        reconnectTimer = window.setTimeout(connect, 2000);
      }
    };
    ws.onerror = () => {
      ws?.close();
    };
  };

  connect();

  return () => {
    closedByCaller = true;
    onStatusChange?.(false);
    if (reconnectTimer !== undefined) {
      window.clearTimeout(reconnectTimer);
    }
    ws?.close();
  };
}
