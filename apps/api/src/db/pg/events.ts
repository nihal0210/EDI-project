import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type { EventSource, EventStatus, EventType } from '@watchtower/shared';
import type { EventsRepository, InsertEventInput, InsertEventResult } from '../interfaces.js';
import type { EventRow } from '../types.js';

function mapEventRow(row: Record<string, unknown>): EventRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    event_id: row['event_id'] as string,
    type: row['type'] as EventType,
    ts: new Date(row['ts'] as string | Date),
    received_at: new Date(row['received_at'] as string | Date),
    user_id: (row['user_id'] as string | null) ?? null,
    session_id: (row['session_id'] as string | null) ?? null,
    device_id: (row['device_id'] as string | null) ?? null,
    ip_id: (row['ip_id'] as string | null) ?? null,
    resource_id: (row['resource_id'] as string | null) ?? null,
    status: (row['status'] as EventStatus | null) ?? null,
    error_code: (row['error_code'] as string | null) ?? null,
    meta: (row['meta'] as Record<string, unknown> | null) ?? null,
    source: row['source'] as EventSource,
    sdk_version: (row['sdk_version'] as string | null) ?? null,
    raw_ip: (row['raw_ip'] as string | null) ?? null,
    raw_ip_expires_at: row['raw_ip_expires_at']
      ? new Date(row['raw_ip_expires_at'] as string | Date)
      : null,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

export class PgEventsRepository implements EventsRepository {
  private readonly ensuredPartitions = new Set<string>();

  public constructor(private readonly pool: Pool) {}

  public async ensurePartition(ts: Date): Promise<string> {
    const key = `${String(ts.getUTCFullYear())}-${String(ts.getUTCMonth() + 1).padStart(2, '0')}`;
    if (this.ensuredPartitions.has(key)) {
      return `events_${key.replace('-', '_')}`;
    }

    const res = await this.pool.query<{ ensure_events_partition: string }>(
      'SELECT ensure_events_partition($1::timestamptz)',
      [ts.toISOString()],
    );
    const partName = res.rows[0]?.ensure_events_partition;
    if (!partName) {
      throw new Error('Failed to ensure events partition');
    }
    this.ensuredPartitions.add(key);
    return partName;
  }

  public async insertEvent(input: InsertEventInput): Promise<InsertEventResult> {
    await this.ensurePartition(input.ts);
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
        `${input.project_id}:${input.event_id}`,
      ]);

      const existing = await client.query(
        'SELECT * FROM events WHERE project_id = $1 AND event_id = $2 LIMIT 1',
        [input.project_id, input.event_id],
      );
      if (existing.rows[0]) {
        await client.query('COMMIT');
        return {
          inserted: false,
          duplicate: true,
          event: mapEventRow(existing.rows[0] as Record<string, unknown>),
        };
      }

      const id = input.id ?? crypto.randomUUID();
      const receivedAt = input.received_at ?? new Date();
      const inserted = await client.query(
        `INSERT INTO events (
           id, project_id, event_id, type, ts, received_at,
           user_id, session_id, device_id, ip_id, resource_id,
           status, error_code, meta, source, sdk_version, raw_ip, raw_ip_expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb, $15, $16, $17, $18)
         RETURNING *`,
        [
          id,
          input.project_id,
          input.event_id,
          input.type,
          input.ts.toISOString(),
          receivedAt.toISOString(),
          input.user_id ?? null,
          input.session_id ?? null,
          input.device_id ?? null,
          input.ip_id ?? null,
          input.resource_id ?? null,
          input.status ?? null,
          input.error_code ?? null,
          input.meta ? JSON.stringify(input.meta) : null,
          input.source,
          input.sdk_version ?? null,
          input.raw_ip ?? null,
          input.raw_ip_expires_at ? input.raw_ip_expires_at.toISOString() : null,
        ],
      );
      await client.query('COMMIT');
      const row = inserted.rows[0] as Record<string, unknown> | undefined;
      if (!row) throw new Error('Failed to insert event');
      return {
        inserted: true,
        duplicate: false,
        event: mapEventRow(row),
      };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  public async getEventById(projectId: string, id: string): Promise<EventRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM events WHERE project_id = $1 AND id = $2 LIMIT 1',
      [projectId, id],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapEventRow(row) : null;
  }

  public async getEventByEventId(projectId: string, eventId: string): Promise<EventRow | null> {
    const res = await this.pool.query(
      'SELECT * FROM events WHERE project_id = $1 AND event_id = $2 LIMIT 1',
      [projectId, eventId],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapEventRow(row) : null;
  }

  public async listEvents(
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
    const conditions: string[] = ['project_id = $1'];
    const params: unknown[] = [projectId];
    let idx = 2;

    if (filter?.user_id) {
      conditions.push(`user_id = $${String(idx)}`);
      params.push(filter.user_id);
      idx += 1;
    }
    if (filter?.ip_id) {
      conditions.push(`ip_id = $${String(idx)}`);
      params.push(filter.ip_id);
      idx += 1;
    }
    if (filter?.type) {
      conditions.push(`type = $${String(idx)}`);
      params.push(filter.type);
      idx += 1;
    }
    if (filter?.from) {
      conditions.push(`ts >= $${String(idx)}`);
      params.push(filter.from.toISOString());
      idx += 1;
    }
    if (filter?.to) {
      conditions.push(`ts <= $${String(idx)}`);
      params.push(filter.to.toISOString());
      idx += 1;
    }

    const limit = filter?.limit ?? 500;
    params.push(limit);

    const sql = `SELECT * FROM events WHERE ${conditions.join(' AND ')} ORDER BY ts ASC LIMIT $${String(idx)}`;
    const res = await this.pool.query(sql, params);
    return res.rows.map((r) => mapEventRow(r as Record<string, unknown>));
  }

  public async countEventsByType(projectId: string): Promise<Record<string, number>> {
    const res = await this.pool.query<{ type: string; cnt: string }>(
      'SELECT type, COUNT(*)::text AS cnt FROM events WHERE project_id = $1 GROUP BY type ORDER BY type ASC',
      [projectId],
    );
    const counts: Record<string, number> = {};
    for (const row of res.rows) {
      counts[row.type] = Number.parseInt(row.cnt, 10);
    }
    return counts;
  }

  public async purgeExpiredRawIps(projectId: string, asOf: Date): Promise<number> {
    const res = await this.pool.query(
      `UPDATE events
       SET raw_ip = NULL, raw_ip_expires_at = NULL
       WHERE project_id = $1
         AND raw_ip IS NOT NULL
         AND raw_ip_expires_at IS NOT NULL
         AND raw_ip_expires_at <= $2`,
      [projectId, asOf.toISOString()],
    );
    return res.rowCount ?? 0;
  }

  public async purgeExpiredEvents(projectId: string, olderThan: Date): Promise<number> {
    const res = await this.pool.query(
      `DELETE FROM events
       WHERE project_id = $1 AND ts < $2`,
      [projectId, olderThan.toISOString()],
    );
    return res.rowCount ?? 0;
  }
}
