import crypto from 'node:crypto';
import type {
  AlertSeverity,
  AlertState,
  EntityType,
  EventType,
  ProjectSettings,
  RelationType,
  ResourceSensitivity,
  RiskStatus,
  WebhookEventType,
} from '@watchtower/shared';
import type {
  DetectionRepository,
  EntitiesRepository,
  EventsRepository,
  GraphRepository,
  InsertEventInput,
  InsertEventResult,
  ProjectsRepository,
  RepositoryRegistry,
  ResponseAndReportsRepository,
} from '../interfaces.js';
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
} from '../types.js';

function minDate(a: Date, b: Date): Date {
  return a.getTime() <= b.getTime() ? a : b;
}

function maxDate(a: Date, b: Date): Date {
  return a.getTime() >= b.getTime() ? a : b;
}

class MemoryProjectsRepository implements ProjectsRepository {
  private readonly projects = new Map<string, ProjectRow>();
  private readonly apiKeys = new Map<string, ApiKeyRow>();
  private readonly adminUsers = new Map<string, AdminUserRow>();
  private readonly auditLogs: PlatformAuditLogRow[] = [];

  public createProject(input: {
    id?: string;
    name: string;
    settings: ProjectSettings;
    hmac_secret_encrypted: string;
    firebase_credentials_encrypted?: string | null;
  }): Promise<ProjectRow> {
    const row: ProjectRow = {
      id: input.id ?? crypto.randomUUID(),
      name: input.name,
      settings: structuredClone(input.settings),
      hmac_secret_encrypted: input.hmac_secret_encrypted,
      firebase_credentials_encrypted: input.firebase_credentials_encrypted ?? null,
      created_at: new Date(),
    };
    this.projects.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getProjectById(projectId: string): Promise<ProjectRow | null> {
    const row = this.projects.get(projectId);
    return Promise.resolve(row ? structuredClone(row) : null);
  }

  public listProjects(): Promise<ProjectRow[]> {
    return Promise.resolve([...this.projects.values()].map((p) => structuredClone(p)));
  }

  public updateProjectSettings(
    projectId: string,
    settings: ProjectSettings,
  ): Promise<ProjectRow | null> {
    const existing = this.projects.get(projectId);
    if (!existing) return Promise.resolve(null);
    existing.settings = structuredClone(settings);
    return Promise.resolve(structuredClone(existing));
  }

  public updateProjectFirebaseCredentials(
    projectId: string,
    encryptedCredentials: string | null,
  ): Promise<ProjectRow | null> {
    const existing = this.projects.get(projectId);
    if (!existing) return Promise.resolve(null);
    existing.firebase_credentials_encrypted = encryptedCredentials;
    return Promise.resolve(structuredClone(existing));
  }

  public createApiKey(input: {
    id?: string;
    project_id: string;
    kind: ApiKeyRow['kind'];
    key_hash: string;
    prefix: string;
    allowed_origins?: string[];
  }): Promise<ApiKeyRow> {
    const row: ApiKeyRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      kind: input.kind,
      key_hash: input.key_hash,
      prefix: input.prefix,
      allowed_origins: [...(input.allowed_origins ?? [])],
      revoked_at: null,
      created_at: new Date(),
    };
    this.apiKeys.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public listApiKeys(projectId: string): Promise<ApiKeyRow[]> {
    return Promise.resolve(
      [...this.apiKeys.values()]
        .filter((k) => k.project_id === projectId)
        .map((k) => structuredClone(k)),
    );
  }

  public findApiKeyByHash(keyHash: string): Promise<ApiKeyRow | null> {
    const match = [...this.apiKeys.values()].find((k) => k.key_hash === keyHash);
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public revokeApiKey(
    projectId: string,
    keyId: string,
    revokedAt: Date = new Date(),
  ): Promise<ApiKeyRow | null> {
    const existing = this.apiKeys.get(keyId);
    if (!existing || existing.project_id !== projectId) return Promise.resolve(null);
    existing.revoked_at = new Date(revokedAt.getTime());
    return Promise.resolve(structuredClone(existing));
  }

  public createAdminUser(input: {
    id?: string;
    project_id?: string | null;
    email: string;
    password_hash: string;
    role: AdminUserRow['role'];
    project_ids: string[];
  }): Promise<AdminUserRow> {
    const row: AdminUserRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id ?? null,
      email: input.email,
      password_hash: input.password_hash,
      role: input.role,
      project_ids: [...input.project_ids],
      created_at: new Date(),
    };
    this.adminUsers.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public findAdminUserByEmail(email: string): Promise<AdminUserRow | null> {
    const match = [...this.adminUsers.values()].find((u) => u.email === email);
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listAdminUsersByProject(projectId: string): Promise<AdminUserRow[]> {
    return Promise.resolve(
      [...this.adminUsers.values()]
        .filter((u) => u.project_id === projectId || u.project_ids.includes(projectId))
        .map((u) => structuredClone(u)),
    );
  }

  public updateAdminUserProjects(
    adminId: string,
    projectIds: string[],
  ): Promise<AdminUserRow | null> {
    const user = this.adminUsers.get(adminId);
    if (!user) return Promise.resolve(null);
    user.project_ids = [...projectIds];
    return Promise.resolve(structuredClone(user));
  }

  public appendAuditLog(input: {
    id?: string;
    project_id: string | null;
    admin_user_id: string | null;
    action: string;
    detail?: Record<string, unknown>;
  }): Promise<PlatformAuditLogRow> {
    const row: PlatformAuditLogRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      admin_user_id: input.admin_user_id,
      action: input.action,
      detail: structuredClone(input.detail ?? {}),
      created_at: new Date(),
    };
    this.auditLogs.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listAuditLogs(projectId: string, limit = 100): Promise<PlatformAuditLogRow[]> {
    return Promise.resolve(
      this.auditLogs
        .filter((l) => l.project_id === projectId)
        .slice(-limit)
        .reverse()
        .map((l) => structuredClone(l)),
    );
  }
}

class MemoryEntitiesRepository implements EntitiesRepository {
  private readonly users = new Map<string, MonitoredUserRow>();
  private readonly devices = new Map<string, DeviceRow>();
  private readonly sessions = new Map<string, SessionRow>();
  private readonly ips = new Map<string, IpEntityRow>();
  private readonly resources = new Map<string, ResourceRow>();

  public upsertMonitoredUser(input: {
    id?: string;
    project_id: string;
    external_uid: string;
    email?: string | null;
    display_name?: string | null;
    seen_at: Date;
  }): Promise<MonitoredUserRow> {
    const existing = [...this.users.values()].find(
      (u) => u.project_id === input.project_id && u.external_uid === input.external_uid,
    );
    if (existing) {
      existing.email = input.email ?? existing.email;
      existing.display_name = input.display_name ?? existing.display_name;
      existing.first_seen = minDate(existing.first_seen, input.seen_at);
      existing.last_seen = maxDate(existing.last_seen, input.seen_at);
      return Promise.resolve(structuredClone(existing));
    }

    const row: MonitoredUserRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      external_uid: input.external_uid,
      email: input.email ?? null,
      display_name: input.display_name ?? null,
      first_seen: new Date(input.seen_at.getTime()),
      last_seen: new Date(input.seen_at.getTime()),
      current_risk: 0,
      current_status: 'ACTIVE',
      created_at: new Date(),
    };
    this.users.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getMonitoredUserById(projectId: string, userId: string): Promise<MonitoredUserRow | null> {
    const row = this.users.get(userId);
    return Promise.resolve(row && row.project_id === projectId ? structuredClone(row) : null);
  }

  public getMonitoredUserByExternalUid(
    projectId: string,
    externalUid: string,
  ): Promise<MonitoredUserRow | null> {
    const match = [...this.users.values()].find(
      (u) => u.project_id === projectId && u.external_uid === externalUid,
    );
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listMonitoredUsers(projectId: string): Promise<MonitoredUserRow[]> {
    return Promise.resolve(
      [...this.users.values()]
        .filter((u) => u.project_id === projectId)
        .sort((a, b) => b.last_seen.getTime() - a.last_seen.getTime())
        .map((u) => structuredClone(u)),
    );
  }

  public updateMonitoredUserRisk(
    projectId: string,
    userId: string,
    risk: number,
    status: RiskStatus,
  ): Promise<MonitoredUserRow | null> {
    const row = this.users.get(userId);
    if (!row || row.project_id !== projectId) return Promise.resolve(null);
    row.current_risk = risk;
    row.current_status = status;
    return Promise.resolve(structuredClone(row));
  }

  public upsertDevice(input: {
    id?: string;
    project_id: string;
    device_key: string;
    user_id: string;
    seen_at: Date;
    ua_browser?: string | null;
    ua_os?: string | null;
    ua_device_class?: string | null;
  }): Promise<DeviceRow> {
    const existing = [...this.devices.values()].find(
      (d) =>
        d.project_id === input.project_id &&
        d.user_id === input.user_id &&
        d.device_key === input.device_key,
    );
    if (existing) {
      existing.first_seen = minDate(existing.first_seen, input.seen_at);
      existing.last_seen = maxDate(existing.last_seen, input.seen_at);
      existing.ua_browser = input.ua_browser ?? existing.ua_browser;
      existing.ua_os = input.ua_os ?? existing.ua_os;
      existing.ua_device_class = input.ua_device_class ?? existing.ua_device_class;
      return Promise.resolve(structuredClone(existing));
    }

    const row: DeviceRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      device_key: input.device_key,
      user_id: input.user_id,
      first_seen: new Date(input.seen_at.getTime()),
      last_seen: new Date(input.seen_at.getTime()),
      ua_browser: input.ua_browser ?? null,
      ua_os: input.ua_os ?? null,
      ua_device_class: input.ua_device_class ?? null,
      created_at: new Date(),
    };
    this.devices.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getDeviceByKey(
    projectId: string,
    userId: string,
    deviceKey: string,
  ): Promise<DeviceRow | null> {
    const match = [...this.devices.values()].find(
      (d) => d.project_id === projectId && d.user_id === userId && d.device_key === deviceKey,
    );
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listDevices(projectId: string): Promise<DeviceRow[]> {
    return Promise.resolve(
      [...this.devices.values()]
        .filter((d) => d.project_id === projectId)
        .sort((a, b) => a.first_seen.getTime() - b.first_seen.getTime())
        .map((d) => structuredClone(d)),
    );
  }

  public listDevicesByUser(projectId: string, userId: string): Promise<DeviceRow[]> {
    return Promise.resolve(
      [...this.devices.values()]
        .filter((d) => d.project_id === projectId && d.user_id === userId)
        .sort((a, b) => a.first_seen.getTime() - b.first_seen.getTime())
        .map((d) => structuredClone(d)),
    );
  }

  public upsertSession(input: {
    id?: string;
    project_id: string;
    session_key: string;
    user_id: string;
    device_id?: string | null;
    started_at: Date;
    last_heartbeat_at?: Date | null;
    ended_at?: Date | null;
  }): Promise<SessionRow> {
    const existing = [...this.sessions.values()].find(
      (s) => s.project_id === input.project_id && s.session_key === input.session_key,
    );
    if (existing) {
      existing.device_id = input.device_id ?? existing.device_id;
      existing.started_at = minDate(existing.started_at, input.started_at);
      if (input.last_heartbeat_at) {
        existing.last_heartbeat_at = existing.last_heartbeat_at
          ? maxDate(existing.last_heartbeat_at, input.last_heartbeat_at)
          : new Date(input.last_heartbeat_at.getTime());
      }
      existing.ended_at = input.ended_at ?? existing.ended_at;
      return Promise.resolve(structuredClone(existing));
    }

    const row: SessionRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      session_key: input.session_key,
      user_id: input.user_id,
      device_id: input.device_id ?? null,
      started_at: new Date(input.started_at.getTime()),
      last_heartbeat_at: input.last_heartbeat_at
        ? new Date(input.last_heartbeat_at.getTime())
        : null,
      ended_at: input.ended_at ? new Date(input.ended_at.getTime()) : null,
      created_at: new Date(),
    };
    this.sessions.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getSessionByKey(projectId: string, sessionKey: string): Promise<SessionRow | null> {
    const match = [...this.sessions.values()].find(
      (s) => s.project_id === projectId && s.session_key === sessionKey,
    );
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listSessions(projectId: string): Promise<SessionRow[]> {
    return Promise.resolve(
      [...this.sessions.values()]
        .filter((s) => s.project_id === projectId)
        .sort((a, b) => a.started_at.getTime() - b.started_at.getTime())
        .map((s) => structuredClone(s)),
    );
  }

  public listSessionsByUser(projectId: string, userId: string): Promise<SessionRow[]> {
    return Promise.resolve(
      [...this.sessions.values()]
        .filter((s) => s.project_id === projectId && s.user_id === userId)
        .sort((a, b) => a.started_at.getTime() - b.started_at.getTime())
        .map((s) => structuredClone(s)),
    );
  }

  public upsertIpEntity(input: {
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
  }): Promise<IpEntityRow> {
    const existing = [...this.ips.values()].find(
      (ip) => ip.project_id === input.project_id && ip.ip_hash === input.ip_hash,
    );
    if (existing) {
      existing.raw_ip = input.raw_ip ?? existing.raw_ip;
      existing.raw_ip_expires_at = input.raw_ip_expires_at ?? existing.raw_ip_expires_at;
      existing.country = input.country ?? existing.country;
      existing.city = input.city ?? existing.city;
      existing.lat = input.lat ?? existing.lat;
      existing.lon = input.lon ?? existing.lon;
      existing.asn = input.asn ?? existing.asn;
      existing.isp = input.isp ?? existing.isp;
      existing.first_seen = minDate(existing.first_seen, input.seen_at);
      existing.last_seen = maxDate(existing.last_seen, input.seen_at);
      return Promise.resolve(structuredClone(existing));
    }

    const row: IpEntityRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      ip_hash: input.ip_hash,
      raw_ip: input.raw_ip ?? null,
      raw_ip_expires_at: input.raw_ip_expires_at
        ? new Date(input.raw_ip_expires_at.getTime())
        : null,
      country: input.country ?? null,
      city: input.city ?? null,
      lat: input.lat ?? null,
      lon: input.lon ?? null,
      asn: input.asn ?? null,
      isp: input.isp ?? null,
      first_seen: new Date(input.seen_at.getTime()),
      last_seen: new Date(input.seen_at.getTime()),
      created_at: new Date(),
    };
    this.ips.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getIpEntityByHash(projectId: string, ipHash: string): Promise<IpEntityRow | null> {
    const match = [...this.ips.values()].find(
      (ip) => ip.project_id === projectId && ip.ip_hash === ipHash,
    );
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listIpEntities(projectId: string): Promise<IpEntityRow[]> {
    return Promise.resolve(
      [...this.ips.values()]
        .filter((ip) => ip.project_id === projectId)
        .sort((a, b) => b.last_seen.getTime() - a.last_seen.getTime())
        .map((ip) => structuredClone(ip)),
    );
  }

  public upsertResource(input: {
    id?: string;
    project_id: string;
    name: string;
    sensitivity?: ResourceSensitivity;
    seen_at: Date;
  }): Promise<ResourceRow> {
    const existing = [...this.resources.values()].find(
      (r) => r.project_id === input.project_id && r.name === input.name,
    );
    if (existing) {
      if (input.sensitivity === 'sensitive') {
        existing.sensitivity = 'sensitive';
      }
      existing.first_seen = minDate(existing.first_seen, input.seen_at);
      return Promise.resolve(structuredClone(existing));
    }

    const row: ResourceRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      name: input.name,
      sensitivity: input.sensitivity ?? 'normal',
      first_seen: new Date(input.seen_at.getTime()),
      created_at: new Date(),
    };
    this.resources.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getResourceByName(projectId: string, name: string): Promise<ResourceRow | null> {
    const match = [...this.resources.values()].find(
      (r) => r.project_id === projectId && r.name === name,
    );
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listResources(projectId: string): Promise<ResourceRow[]> {
    return Promise.resolve(
      [...this.resources.values()]
        .filter((r) => r.project_id === projectId)
        .sort((a, b) => a.first_seen.getTime() - b.first_seen.getTime())
        .map((r) => structuredClone(r)),
    );
  }

  public purgeExpiredRawIps(projectId: string, asOf: Date): Promise<number> {
    let cleared = 0;
    const cutoffMs = asOf.getTime();
    for (const ip of this.ips.values()) {
      if (
        ip.project_id === projectId &&
        ip.raw_ip !== null &&
        ip.raw_ip_expires_at !== null &&
        ip.raw_ip_expires_at.getTime() <= cutoffMs
      ) {
        ip.raw_ip = null;
        ip.raw_ip_expires_at = null;
        cleared += 1;
      }
    }
    return Promise.resolve(cleared);
  }
}

class MemoryEventsRepository implements EventsRepository {
  private readonly events: EventRow[] = [];
  private readonly partitions = new Set<string>();

  public ensurePartition(ts: Date): Promise<string> {
    const partName = `events_${String(ts.getUTCFullYear())}_${String(ts.getUTCMonth() + 1).padStart(2, '0')}`;
    this.partitions.add(partName);
    return Promise.resolve(partName);
  }

  public async insertEvent(input: InsertEventInput): Promise<InsertEventResult> {
    await this.ensurePartition(input.ts);
    const existing = this.events.find(
      (e) => e.project_id === input.project_id && e.event_id === input.event_id,
    );
    if (existing) {
      return { inserted: false, duplicate: true, event: structuredClone(existing) };
    }

    const row: EventRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      event_id: input.event_id,
      type: input.type,
      ts: new Date(input.ts.getTime()),
      received_at: new Date((input.received_at ?? new Date()).getTime()),
      user_id: input.user_id ?? null,
      session_id: input.session_id ?? null,
      device_id: input.device_id ?? null,
      ip_id: input.ip_id ?? null,
      resource_id: input.resource_id ?? null,
      status: input.status ?? null,
      error_code: input.error_code ?? null,
      meta: input.meta ? structuredClone(input.meta) : null,
      source: input.source,
      sdk_version: input.sdk_version ?? null,
      raw_ip: input.raw_ip ?? null,
      raw_ip_expires_at: input.raw_ip_expires_at
        ? new Date(input.raw_ip_expires_at.getTime())
        : null,
      created_at: new Date(),
    };
    this.events.push(row);
    return { inserted: true, duplicate: false, event: structuredClone(row) };
  }

  public getEventById(projectId: string, id: string): Promise<EventRow | null> {
    const match = this.events.find((e) => e.project_id === projectId && e.id === id);
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public getEventByEventId(projectId: string, eventId: string): Promise<EventRow | null> {
    const match = this.events.find((e) => e.project_id === projectId && e.event_id === eventId);
    return Promise.resolve(match ? structuredClone(match) : null);
  }

  public listEvents(
    projectId: string,
    filter?: {
      user_id?: string;
      ip_id?: string;
      type?: EventType;
      from?: Date;
      to?: Date;
      limit?: number;
    },
  ): Promise<EventRow[]> {
    const limit = filter?.limit ?? 500;
    const filtered = this.events
      .filter((e) => {
        if (e.project_id !== projectId) return false;
        if (filter?.user_id && e.user_id !== filter.user_id) return false;
        if (filter?.ip_id && e.ip_id !== filter.ip_id) return false;
        if (filter?.type && e.type !== filter.type) return false;
        if (filter?.from && e.ts.getTime() < filter.from.getTime()) return false;
        if (filter?.to && e.ts.getTime() > filter.to.getTime()) return false;
        return true;
      })
      .sort((a, b) => a.ts.getTime() - b.ts.getTime())
      .slice(0, limit);
    return Promise.resolve(filtered.map((e) => structuredClone(e)));
  }

  public countEventsByType(projectId: string): Promise<Record<string, number>> {
    const counts: Record<string, number> = {};
    for (const ev of this.events) {
      if (ev.project_id !== projectId) continue;
      counts[ev.type] = (counts[ev.type] ?? 0) + 1;
    }
    return Promise.resolve(counts);
  }

  public purgeExpiredRawIps(projectId: string, asOf: Date): Promise<number> {
    let cleared = 0;
    const cutoffMs = asOf.getTime();
    for (const ev of this.events) {
      if (
        ev.project_id === projectId &&
        ev.raw_ip !== null &&
        ev.raw_ip_expires_at !== null &&
        ev.raw_ip_expires_at.getTime() <= cutoffMs
      ) {
        ev.raw_ip = null;
        ev.raw_ip_expires_at = null;
        cleared += 1;
      }
    }
    return Promise.resolve(cleared);
  }

  public purgeExpiredEvents(projectId: string, olderThan: Date): Promise<number> {
    const cutoffMs = olderThan.getTime();
    let removed = 0;
    for (let i = this.events.length - 1; i >= 0; i -= 1) {
      const ev = this.events[i];
      if (ev && ev.project_id === projectId && ev.ts.getTime() < cutoffMs) {
        this.events.splice(i, 1);
        removed += 1;
      }
    }
    return Promise.resolve(removed);
  }
}

class MemoryGraphRepository implements GraphRepository {
  private readonly edges: GraphEdgeRow[] = [];

  public upsertEdge(input: {
    id?: string;
    project_id: string;
    relation: RelationType;
    src_type: EntityType;
    src_id: string;
    dst_type: EntityType;
    dst_id: string;
    seen_at: Date;
    event_id: string;
  }): Promise<GraphEdgeRow> {
    const existing = this.edges.find(
      (e) =>
        e.project_id === input.project_id &&
        e.relation === input.relation &&
        e.src_type === input.src_type &&
        e.src_id === input.src_id &&
        e.dst_type === input.dst_type &&
        e.dst_id === input.dst_id,
    );
    if (existing) {
      if (!existing.event_ids.includes(input.event_id)) {
        existing.first_seen = minDate(existing.first_seen, input.seen_at);
        existing.last_seen = maxDate(existing.last_seen, input.seen_at);
        existing.count += 1;
        existing.event_ids.push(input.event_id);
      }
      return Promise.resolve(structuredClone(existing));
    }

    const row: GraphEdgeRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      relation: input.relation,
      src_type: input.src_type,
      src_id: input.src_id,
      dst_type: input.dst_type,
      dst_id: input.dst_id,
      first_seen: new Date(input.seen_at.getTime()),
      last_seen: new Date(input.seen_at.getTime()),
      count: 1,
      event_ids: [input.event_id],
      created_at: new Date(),
    };
    this.edges.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listEdges(
    projectId: string,
    filter?: { at?: Date; src_id?: string; dst_id?: string },
  ): Promise<GraphEdgeRow[]> {
    return Promise.resolve(
      this.edges
        .filter((e) => {
          if (e.project_id !== projectId) return false;
          if (filter?.at && e.first_seen.getTime() > filter.at.getTime()) return false;
          if (filter?.src_id && e.src_id !== filter.src_id) return false;
          if (filter?.dst_id && e.dst_id !== filter.dst_id) return false;
          return true;
        })
        .sort((a, b) => a.first_seen.getTime() - b.first_seen.getTime())
        .map((e) => structuredClone(e)),
    );
  }
}

class MemoryDetectionRepository implements DetectionRepository {
  private readonly signals: SignalRow[] = [];
  private readonly snapshots: RiskSnapshotRow[] = [];
  private readonly alerts = new Map<string, AlertRow>();
  private readonly baselines: BaselineRow[] = [];

  public insertSignal(input: {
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
  }): Promise<SignalRow> {
    const row: SignalRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      user_id: input.user_id ?? null,
      entity_type: input.entity_type ?? 'USER',
      entity_id: input.entity_id ?? input.user_id ?? null,
      detector: input.detector,
      signal_type: input.signal_type,
      probability: input.probability,
      created_at: new Date((input.created_at ?? new Date()).getTime()),
      expires_at: new Date(input.expires_at.getTime()),
      evidence: structuredClone(input.evidence ?? {}),
    };
    this.signals.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listActiveSignals(
    projectId: string,
    userId: string,
    asOf: Date,
    maxAgeMinutes: number,
  ): Promise<SignalRow[]> {
    const cutoff = asOf.getTime() - maxAgeMinutes * 60_000;
    return Promise.resolve(
      this.signals
        .filter(
          (s) =>
            s.project_id === projectId &&
            s.user_id === userId &&
            s.created_at.getTime() <= asOf.getTime() &&
            s.created_at.getTime() >= cutoff,
        )
        .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
        .map((s) => structuredClone(s)),
    );
  }

  public listSignals(projectId: string, userId?: string): Promise<SignalRow[]> {
    return Promise.resolve(
      this.signals
        .filter((s) => s.project_id === projectId && (!userId || s.user_id === userId))
        .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
        .map((s) => structuredClone(s)),
    );
  }

  public insertRiskSnapshot(input: {
    id?: string;
    project_id: string;
    user_id: string;
    ts: Date;
    score: number;
    status: RiskStatus;
    reasons: RiskReason[];
  }): Promise<RiskSnapshotRow> {
    const row: RiskSnapshotRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      user_id: input.user_id,
      ts: new Date(input.ts.getTime()),
      score: input.score,
      status: input.status,
      reasons: structuredClone(input.reasons),
      created_at: new Date(),
    };
    this.snapshots.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listRiskSnapshots(
    projectId: string,
    userId: string,
    limit = 100,
  ): Promise<RiskSnapshotRow[]> {
    return Promise.resolve(
      this.snapshots
        .filter((s) => s.project_id === projectId && s.user_id === userId)
        .sort((a, b) => b.ts.getTime() - a.ts.getTime())
        .slice(0, limit)
        .map((s) => structuredClone(s)),
    );
  }

  public listLatestRiskSnapshotsAt(projectId: string, at: Date): Promise<RiskSnapshotRow[]> {
    const latestByUser = new Map<string, RiskSnapshotRow>();
    for (const snap of this.snapshots) {
      if (snap.project_id !== projectId || snap.ts.getTime() > at.getTime()) continue;
      const existing = latestByUser.get(snap.user_id);
      if (
        !existing ||
        snap.ts.getTime() > existing.ts.getTime() ||
        (snap.ts.getTime() === existing.ts.getTime() &&
          snap.created_at.getTime() >= existing.created_at.getTime())
      ) {
        latestByUser.set(snap.user_id, snap);
      }
    }
    return Promise.resolve([...latestByUser.values()].map((s) => structuredClone(s)));
  }

  public createAlert(input: {
    id?: string;
    project_id: string;
    user_id?: string | null;
    rule_or_detector: string;
    severity: AlertSeverity;
    title: string;
    reasons: RiskReason[];
    state?: AlertState;
    created_at?: Date;
  }): Promise<AlertRow> {
    const createdAt = new Date((input.created_at ?? new Date()).getTime());
    const row: AlertRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      user_id: input.user_id ?? null,
      rule_or_detector: input.rule_or_detector,
      severity: input.severity,
      title: input.title,
      reasons: structuredClone(input.reasons),
      state: input.state ?? 'open',
      created_at: createdAt,
      updated_at: new Date(createdAt.getTime()),
    };
    this.alerts.set(row.id, row);
    return Promise.resolve(structuredClone(row));
  }

  public getAlertById(projectId: string, alertId: string): Promise<AlertRow | null> {
    const row = this.alerts.get(alertId);
    return Promise.resolve(row && row.project_id === projectId ? structuredClone(row) : null);
  }

  public listAlerts(
    projectId: string,
    filter?: { state?: AlertState; severity?: AlertSeverity; user_id?: string; at?: Date },
  ): Promise<AlertRow[]> {
    return Promise.resolve(
      [...this.alerts.values()]
        .filter((a) => {
          if (a.project_id !== projectId) return false;
          if (filter?.state && a.state !== filter.state) return false;
          if (filter?.severity && a.severity !== filter.severity) return false;
          if (filter?.user_id && a.user_id !== filter.user_id) return false;
          if (filter?.at && a.created_at.getTime() > filter.at.getTime()) return false;
          return true;
        })
        .sort((a, b) => b.created_at.getTime() - a.created_at.getTime())
        .map((a) => structuredClone(a)),
    );
  }

  public updateAlertState(
    projectId: string,
    alertId: string,
    state: AlertState,
    updatedAt: Date = new Date(),
  ): Promise<AlertRow | null> {
    const row = this.alerts.get(alertId);
    if (!row || row.project_id !== projectId) return Promise.resolve(null);
    row.state = state;
    row.updated_at = new Date(updatedAt.getTime());
    return Promise.resolve(structuredClone(row));
  }

  public upsertBaseline(input: {
    id?: string;
    project_id: string;
    user_id: string | null;
    feature_name: string;
    stats: Record<string, unknown>;
    updated_at?: Date;
  }): Promise<BaselineRow> {
    const existing = this.baselines.find(
      (b) =>
        b.project_id === input.project_id &&
        b.user_id === input.user_id &&
        b.feature_name === input.feature_name,
    );
    const updatedAt = new Date((input.updated_at ?? new Date()).getTime());
    if (existing) {
      existing.stats = structuredClone(input.stats);
      existing.updated_at = updatedAt;
      return Promise.resolve(structuredClone(existing));
    }

    const row: BaselineRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      user_id: input.user_id,
      feature_name: input.feature_name,
      stats: structuredClone(input.stats),
      created_at: new Date(),
      updated_at: updatedAt,
    };
    this.baselines.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public getBaseline(
    projectId: string,
    userId: string | null,
    featureName: string,
  ): Promise<BaselineRow | null> {
    const match = this.baselines.find(
      (b) => b.project_id === projectId && b.user_id === userId && b.feature_name === featureName,
    );
    return Promise.resolve(match ? structuredClone(match) : null);
  }
}

class MemoryResponseAndReportsRepository implements ResponseAndReportsRepository {
  private readonly endpoints: WebhookEndpointRow[] = [];
  private readonly deliveries: WebhookDeliveryRow[] = [];
  private readonly reports: ReportRow[] = [];

  public createWebhookEndpoint(input: {
    id?: string;
    project_id: string;
    url: string;
    secret_encrypted: string;
    event_types: WebhookEventType[];
    active?: boolean;
  }): Promise<WebhookEndpointRow> {
    const row: WebhookEndpointRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      url: input.url,
      secret_encrypted: input.secret_encrypted,
      event_types: [...input.event_types],
      active: input.active ?? true,
      created_at: new Date(),
    };
    this.endpoints.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listWebhookEndpoints(projectId: string): Promise<WebhookEndpointRow[]> {
    return Promise.resolve(
      this.endpoints.filter((e) => e.project_id === projectId).map((e) => structuredClone(e)),
    );
  }

  public recordWebhookDelivery(input: {
    id?: string;
    project_id: string;
    endpoint_id: string;
    alert_id: string;
    attempt: number;
    status_code?: number | null;
    next_retry_at?: Date | null;
    delivered_at?: Date | null;
  }): Promise<WebhookDeliveryRow> {
    const row: WebhookDeliveryRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      endpoint_id: input.endpoint_id,
      alert_id: input.alert_id,
      attempt: input.attempt,
      status_code: input.status_code ?? null,
      next_retry_at: input.next_retry_at ? new Date(input.next_retry_at.getTime()) : null,
      delivered_at: input.delivered_at ? new Date(input.delivered_at.getTime()) : null,
      created_at: new Date(),
    };
    this.deliveries.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listWebhookDeliveries(projectId: string, alertId?: string): Promise<WebhookDeliveryRow[]> {
    return Promise.resolve(
      this.deliveries
        .filter((d) => d.project_id === projectId && (!alertId || d.alert_id === alertId))
        .map((d) => structuredClone(d)),
    );
  }

  public createReport(input: {
    id?: string;
    project_id: string;
    period_start: Date;
    period_end: Date;
    metrics: Record<string, unknown>;
    summary_text: string;
  }): Promise<ReportRow> {
    const row: ReportRow = {
      id: input.id ?? crypto.randomUUID(),
      project_id: input.project_id,
      period_start: new Date(input.period_start.getTime()),
      period_end: new Date(input.period_end.getTime()),
      metrics: structuredClone(input.metrics),
      summary_text: input.summary_text,
      created_at: new Date(),
    };
    this.reports.push(row);
    return Promise.resolve(structuredClone(row));
  }

  public listReports(projectId: string): Promise<ReportRow[]> {
    return Promise.resolve(
      this.reports
        .filter((r) => r.project_id === projectId)
        .sort((a, b) => b.period_end.getTime() - a.period_end.getTime())
        .map((r) => structuredClone(r)),
    );
  }
}

export function createInMemoryRepositories(): RepositoryRegistry {
  return {
    projects: new MemoryProjectsRepository(),
    entities: new MemoryEntitiesRepository(),
    events: new MemoryEventsRepository(),
    graph: new MemoryGraphRepository(),
    detection: new MemoryDetectionRepository(),
    responseAndReports: new MemoryResponseAndReportsRepository(),
  };
}
