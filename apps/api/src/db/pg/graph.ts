import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type { EntityType, RelationType } from '@watchtower/shared';
import type { GraphRepository } from '../interfaces.js';
import type { GraphEdgeRow } from '../types.js';

function mapEdgeRow(row: Record<string, unknown>): GraphEdgeRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    relation: row['relation'] as RelationType,
    src_type: row['src_type'] as EntityType,
    src_id: row['src_id'] as string,
    dst_type: row['dst_type'] as EntityType,
    dst_id: row['dst_id'] as string,
    first_seen: new Date(row['first_seen'] as string | Date),
    last_seen: new Date(row['last_seen'] as string | Date),
    count: Number(row['count']),
    event_ids: (row['event_ids'] as string[] | null) ?? [],
    created_at: new Date(row['created_at'] as string | Date),
  };
}

export class PgGraphRepository implements GraphRepository {
  public constructor(private readonly pool: Pool) {}

  public async upsertEdge(input: {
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
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const lockKey = `${input.project_id}:${input.relation}:${input.src_id}:${input.dst_id}`;
      await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [lockKey]);

      const existingRes = await client.query(
        `SELECT * FROM graph_edges
         WHERE project_id = $1 AND relation = $2 AND src_type = $3 AND src_id = $4
           AND dst_type = $5 AND dst_id = $6
         LIMIT 1`,
        [
          input.project_id,
          input.relation,
          input.src_type,
          input.src_id,
          input.dst_type,
          input.dst_id,
        ],
      );

      const existing = existingRes.rows[0] as Record<string, unknown> | undefined;
      if (existing) {
        const currentEventIds = (existing['event_ids'] as string[] | null) ?? [];
        if (currentEventIds.includes(input.event_id)) {
          await client.query('COMMIT');
          return mapEdgeRow(existing);
        }

        const updatedRes = await client.query(
          `UPDATE graph_edges
           SET first_seen = LEAST(first_seen, $2::timestamptz),
               last_seen = GREATEST(last_seen, $2::timestamptz),
               count = count + 1,
               event_ids = array_append(event_ids, $3::uuid)
           WHERE project_id = $1 AND id = $4
           RETURNING *`,
          [input.project_id, input.seen_at.toISOString(), input.event_id, existing['id']],
        );
        await client.query('COMMIT');
        return mapEdgeRow(updatedRes.rows[0] as Record<string, unknown>);
      }

      const id = input.id ?? crypto.randomUUID();
      const insertRes = await client.query(
        `INSERT INTO graph_edges (
           id, project_id, relation, src_type, src_id, dst_type, dst_id,
           first_seen, last_seen, count, event_ids
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, 1, ARRAY[$9::uuid])
         RETURNING *`,
        [
          id,
          input.project_id,
          input.relation,
          input.src_type,
          input.src_id,
          input.dst_type,
          input.dst_id,
          input.seen_at.toISOString(),
          input.event_id,
        ],
      );
      await client.query('COMMIT');
      return mapEdgeRow(insertRes.rows[0] as Record<string, unknown>);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  public async listEdges(
    projectId: string,
    filter?: { at?: Date; src_id?: string; dst_id?: string },
  ): Promise<GraphEdgeRow[]> {
    const conditions: string[] = ['project_id = $1'];
    const params: unknown[] = [projectId];
    let idx = 2;

    if (filter?.at) {
      conditions.push(`first_seen <= $${String(idx)}`);
      params.push(filter.at.toISOString());
      idx += 1;
    }
    if (filter?.src_id) {
      conditions.push(`src_id = $${String(idx)}`);
      params.push(filter.src_id);
      idx += 1;
    }
    if (filter?.dst_id) {
      conditions.push(`dst_id = $${String(idx)}`);
      params.push(filter.dst_id);
    }

    const res = await this.pool.query(
      `SELECT * FROM graph_edges WHERE ${conditions.join(' AND ')} ORDER BY first_seen ASC`,
      params,
    );
    return res.rows.map((r) => mapEdgeRow(r as Record<string, unknown>));
  }
}
