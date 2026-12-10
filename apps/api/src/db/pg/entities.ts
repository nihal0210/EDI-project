import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type { ResourceSensitivity, RiskStatus } from '@watchtower/shared';
import type { EntitiesRepository } from '../interfaces.js';
import type {
  DeviceRow,
  IpEntityRow,
  MonitoredUserRow,
  ResourceRow,
  SessionRow,
} from '../types.js';

function mapUserRow(row: Record<string, unknown>): MonitoredUserRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    external_uid: row['external_uid'] as string,
    email: (row['email'] as string | null) ?? null,
    display_name: (row['display_name'] as string | null) ?? null,
    first_seen: new Date(row['first_seen'] as string | Date),
    last_seen: new Date(row['last_seen'] as string | Date),
    current_risk: Number(row['current_risk']),
    current_status: row['current_status'] as RiskStatus,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapDeviceRow(row: Record<string, unknown>): DeviceRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    device_key: row['device_key'] as string,
    user_id: row['user_id'] as string,
    first_seen: new Date(row['first_seen'] as string | Date),
    last_seen: new Date(row['last_seen'] as string | Date),
    ua_browser: (row['ua_browser'] as string | null) ?? null,
    ua_os: (row['ua_os'] as string | null) ?? null,
    ua_device_class: (row['ua_device_class'] as string | null) ?? null,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapSessionRow(row: Record<string, unknown>): SessionRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    session_key: row['session_key'] as string,
    user_id: row['user_id'] as string,
    device_id: (row['device_id'] as string | null) ?? null,
    started_at: new Date(row['started_at'] as string | Date),
    last_heartbeat_at: row['last_heartbeat_at']
      ? new Date(row['last_heartbeat_at'] as string | Date)
      : null,
    ended_at: row['ended_at'] ? new Date(row['ended_at'] as string | Date) : null,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapIpRow(row: Record<string, unknown>): IpEntityRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    ip_hash: row['ip_hash'] as string,
    raw_ip: (row['raw_ip'] as string | null) ?? null,
    raw_ip_expires_at: row['raw_ip_expires_at']
      ? new Date(row['raw_ip_expires_at'] as string | Date)
      : null,
    country: (row['country'] as string | null) ?? null,
    city: (row['city'] as string | null) ?? null,
    lat: row['lat'] !== null && row['lat'] !== undefined ? Number(row['lat']) : null,
    lon: row['lon'] !== null && row['lon'] !== undefined ? Number(row['lon']) : null,
    asn: row['asn'] !== null && row['asn'] !== undefined ? Number(row['asn']) : null,
    isp: (row['isp'] as string | null) ?? null,
    first_seen: new Date(row['first_seen'] as string | Date),
    last_seen: new Date(row['last_seen'] as string | Date),
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapResourceRow(row: Record<string, unknown>): ResourceRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    name: row['name'] as string,
    sensitivity: row['sensitivity'] as ResourceSensitivity,
    first_seen: new Date(row['first_seen'] as string | Date),
    created_at: new Date(row['created_at'] as string | Date),
  };
}

export class PgEntitiesRepository implements EntitiesRepository {
  public constructor(private readonly pool: Pool) {}

  public async upsertMonitoredUser(input: {
    id?: string;
    project_id: string;
    external_uid: string;
    email?: string | null;
    display_name?: string | null;
    seen_at: Date;
  }): Promise<MonitoredUserRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO monitored_users (id, project_id, external_uid, email, display_name, first_seen, last_seen)
       VALUES ($1, $2, $3, $4, $5, $6, $6)
       ON CONFLICT (project_id, external_uid)
       DO UPDATE SET
         email = COALESCE(EXCLUDED.email, monitored_users.email),
         display_name = COALESCE(EXCLUDED.display_name, monitored_users.display_name),
         first_seen = LEAST(monitored_users.first_seen, EXCLUDED.first_seen),
         last_seen = GREATEST(monitored_users.last_seen, EXCLUDED.last_seen)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.external_uid,
        input.email ?? null,
        input.display_name ?? null,
        input.seen_at.toISOString(),
      ],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to upsert monitored_user');
    return mapUserRow(row);
  }

  public async getMonitoredUserById(
    projectId: string,
    userId: string,
  ): Promise<MonitoredUserRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM monitored_users WHERE project_id = $1 AND id = $2',
      [projectId, userId],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapUserRow(row) : null;
  }

  public async getMonitoredUserByExternalUid(
    projectId: string,
    externalUid: string,
  ): Promise<MonitoredUserRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM monitored_users WHERE project_id = $1 AND external_uid = $2',
      [projectId, externalUid],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapUserRow(row) : null;
  }

  public async listMonitoredUsers(projectId: string): Promise<MonitoredUserRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM monitored_users WHERE project_id = $1 ORDER BY last_seen DESC',
      [projectId],
    );
    return res.rows.map((r) => mapUserRow(r as Record<string, unknown>));
  }

  public async updateMonitoredUserRisk(
    projectId: string,
    userId: string,
    risk: number,
    status: RiskStatus,
  ): Promise<MonitoredUserRow | null> {
    const res = await this.pool.query(
      `UPDATE monitored_users
       SET current_risk = $3, current_status = $4
       WHERE project_id = $1 AND id = $2
       RETURNING *`,
      [projectId, userId, risk, status],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapUserRow(row) : null;
  }

  public async upsertDevice(input: {
    id?: string;
    project_id: string;
    device_key: string;
    user_id: string;
    seen_at: Date;
    ua_browser?: string | null;
    ua_os?: string | null;
    ua_device_class?: string | null;
  }): Promise<DeviceRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO devices (id, project_id, device_key, user_id, first_seen, last_seen, ua_browser, ua_os, ua_device_class)
       VALUES ($1, $2, $3, $4, $5, $5, $6, $7, $8)
       ON CONFLICT (project_id, user_id, device_key)
       DO UPDATE SET
         first_seen = LEAST(devices.first_seen, EXCLUDED.first_seen),
         last_seen = GREATEST(devices.last_seen, EXCLUDED.last_seen),
         ua_browser = COALESCE(EXCLUDED.ua_browser, devices.ua_browser),
         ua_os = COALESCE(EXCLUDED.ua_os, devices.ua_os),
         ua_device_class = COALESCE(EXCLUDED.ua_device_class, devices.ua_device_class)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.device_key,
        input.user_id,
        input.seen_at.toISOString(),
        input.ua_browser ?? null,
        input.ua_os ?? null,
        input.ua_device_class ?? null,
      ],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to upsert device');
    return mapDeviceRow(row);
  }

  public async getDeviceByKey(
    projectId: string,
    userId: string,
    deviceKey: string,
  ): Promise<DeviceRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM devices WHERE project_id = $1 AND user_id = $2 AND device_key = $3',
      [projectId, userId, deviceKey],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapDeviceRow(row) : null;
  }

  public async listDevices(projectId: string): Promise<DeviceRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM devices WHERE project_id = $1 ORDER BY first_seen ASC',
      [projectId],
    );
    return res.rows.map((r) => mapDeviceRow(r as Record<string, unknown>));
  }

  public async listDevicesByUser(projectId: string, userId: string): Promise<DeviceRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM devices WHERE project_id = $1 AND user_id = $2 ORDER BY first_seen ASC',
      [projectId, userId],
    );
    return res.rows.map((r) => mapDeviceRow(r as Record<string, unknown>));
  }

  public async upsertSession(input: {
    id?: string;
    project_id: string;
    session_key: string;
    user_id: string;
    device_id?: string | null;
    started_at: Date;
    last_heartbeat_at?: Date | null;
    ended_at?: Date | null;
  }): Promise<SessionRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO sessions (id, project_id, session_key, user_id, device_id, started_at, last_heartbeat_at, ended_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (project_id, session_key)
       DO UPDATE SET
         device_id = COALESCE(EXCLUDED.device_id, sessions.device_id),
         started_at = LEAST(sessions.started_at, EXCLUDED.started_at),
         last_heartbeat_at = CASE
           WHEN EXCLUDED.last_heartbeat_at IS NULL THEN sessions.last_heartbeat_at
           WHEN sessions.last_heartbeat_at IS NULL THEN EXCLUDED.last_heartbeat_at
           ELSE GREATEST(sessions.last_heartbeat_at, EXCLUDED.last_heartbeat_at)
         END,
         ended_at = COALESCE(EXCLUDED.ended_at, sessions.ended_at)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.session_key,
        input.user_id,
        input.device_id ?? null,
        input.started_at.toISOString(),
        input.last_heartbeat_at ? input.last_heartbeat_at.toISOString() : null,
        input.ended_at ? input.ended_at.toISOString() : null,
      ],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to upsert session');
    return mapSessionRow(row);
  }

  public async getSessionByKey(projectId: string, sessionKey: string): Promise<SessionRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM sessions WHERE project_id = $1 AND session_key = $2',
      [projectId, sessionKey],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapSessionRow(row) : null;
  }

  public async listSessions(projectId: string): Promise<SessionRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM sessions WHERE project_id = $1 ORDER BY started_at ASC',
      [projectId],
    );
    return res.rows.map((r) => mapSessionRow(r as Record<string, unknown>));
  }

  public async listSessionsByUser(projectId: string, userId: string): Promise<SessionRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM sessions WHERE project_id = $1 AND user_id = $2 ORDER BY started_at ASC',
      [projectId, userId],
    );
    return res.rows.map((r) => mapSessionRow(r as Record<string, unknown>));
  }

  public async upsertIpEntity(input: {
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
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO ip_entities (
         id, project_id, ip_hash, raw_ip, raw_ip_expires_at,
         country, city, lat, lon, asn, isp, first_seen, last_seen
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
       ON CONFLICT (project_id, ip_hash)
       DO UPDATE SET
         raw_ip = COALESCE(EXCLUDED.raw_ip, ip_entities.raw_ip),
         raw_ip_expires_at = COALESCE(EXCLUDED.raw_ip_expires_at, ip_entities.raw_ip_expires_at),
         country = COALESCE(EXCLUDED.country, ip_entities.country),
         city = COALESCE(EXCLUDED.city, ip_entities.city),
         lat = COALESCE(EXCLUDED.lat, ip_entities.lat),
         lon = COALESCE(EXCLUDED.lon, ip_entities.lon),
         asn = COALESCE(EXCLUDED.asn, ip_entities.asn),
         isp = COALESCE(EXCLUDED.isp, ip_entities.isp),
         first_seen = LEAST(ip_entities.first_seen, EXCLUDED.first_seen),
         last_seen = GREATEST(ip_entities.last_seen, EXCLUDED.last_seen)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.ip_hash,
        input.raw_ip ?? null,
        input.raw_ip_expires_at ? input.raw_ip_expires_at.toISOString() : null,
        input.country ?? null,
        input.city ?? null,
        input.lat ?? null,
        input.lon ?? null,
        input.asn ?? null,
        input.isp ?? null,
        input.seen_at.toISOString(),
      ],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to upsert ip_entity');
    return mapIpRow(row);
  }

  public async getIpEntityByHash(projectId: string, ipHash: string): Promise<IpEntityRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM ip_entities WHERE project_id = $1 AND ip_hash = $2',
      [projectId, ipHash],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapIpRow(row) : null;
  }

  public async listIpEntities(projectId: string): Promise<IpEntityRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM ip_entities WHERE project_id = $1 ORDER BY last_seen DESC',
      [projectId],
    );
    return res.rows.map((r) => mapIpRow(r as Record<string, unknown>));
  }

  public async upsertResource(input: {
    id?: string;
    project_id: string;
    name: string;
    sensitivity?: ResourceSensitivity;
    seen_at: Date;
  }): Promise<ResourceRow> {
    const id = input.id ?? crypto.randomUUID();
    const sensitivity = input.sensitivity ?? 'normal';
    const res = await this.pool.query(
      `INSERT INTO resources (id, project_id, name, sensitivity, first_seen)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (project_id, name)
       DO UPDATE SET
         sensitivity = CASE
           WHEN resources.sensitivity = 'sensitive' OR EXCLUDED.sensitivity = 'sensitive' THEN 'sensitive'
           ELSE 'normal'
         END,
         first_seen = LEAST(resources.first_seen, EXCLUDED.first_seen)
       RETURNING *`,
      [id, input.project_id, input.name, sensitivity, input.seen_at.toISOString()],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to upsert resource');
    return mapResourceRow(row);
  }

  public async getResourceByName(projectId: string, name: string): Promise<ResourceRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM resources WHERE project_id = $1 AND name = $2',
      [projectId, name],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapResourceRow(row) : null;
  }

  public async listResources(projectId: string): Promise<ResourceRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM resources WHERE project_id = $1 ORDER BY first_seen ASC',
      [projectId],
    );
    return res.rows.map((r) => mapResourceRow(r as Record<string, unknown>));
  }

  public async purgeExpiredRawIps(projectId: string, asOf: Date): Promise<number> {
    const res = await this.pool.query(
      `UPDATE ip_entities
       SET raw_ip = NULL, raw_ip_expires_at = NULL
       WHERE project_id = $1
         AND raw_ip IS NOT NULL
         AND raw_ip_expires_at IS NOT NULL
         AND raw_ip_expires_at <= $2`,
      [projectId, asOf.toISOString()],
    );
    return res.rowCount ?? 0;
  }
}
