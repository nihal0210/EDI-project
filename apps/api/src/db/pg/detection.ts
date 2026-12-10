import crypto from 'node:crypto';
import type { Pool } from 'pg';
import {
  AlertSeveritySchema,
  AlertStateSchema,
  EntityTypeSchema,
  RiskStatusSchema,
  type AlertSeverity,
  type AlertState,
  type EntityType,
  type RiskStatus,
} from '@watchtower/shared';
import type { DetectionRepository } from '../interfaces.js';
import type { AlertRow, BaselineRow, RiskReason, RiskSnapshotRow, SignalRow } from '../types.js';

function mapSignalRow(row: Record<string, unknown>): SignalRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    user_id: (row['user_id'] as string | null) ?? null,
    entity_type: EntityTypeSchema.parse(row['entity_type']),
    entity_id: (row['entity_id'] as string | null) ?? null,
    detector: row['detector'] as string,
    signal_type: row['signal_type'] as string,
    probability: Number(row['probability']),
    created_at: new Date(row['created_at'] as string | Date),
    expires_at: new Date(row['expires_at'] as string | Date),
    evidence: (row['evidence'] as Record<string, unknown> | null) ?? {},
  };
}

function mapSnapshotRow(row: Record<string, unknown>): RiskSnapshotRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    user_id: row['user_id'] as string,
    ts: new Date(row['ts'] as string | Date),
    score: Number(row['score']),
    status: RiskStatusSchema.parse(row['status']),
    reasons: (row['reasons'] as RiskReason[] | null) ?? [],
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapAlertRow(row: Record<string, unknown>): AlertRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    user_id: (row['user_id'] as string | null) ?? null,
    rule_or_detector: row['rule_or_detector'] as string,
    severity: AlertSeveritySchema.parse(row['severity']),
    title: row['title'] as string,
    reasons: (row['reasons'] as RiskReason[] | null) ?? [],
    state: AlertStateSchema.parse(row['state']),
    created_at: new Date(row['created_at'] as string | Date),
    updated_at: new Date(row['updated_at'] as string | Date),
  };
}

function mapBaselineRow(row: Record<string, unknown>): BaselineRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    user_id: (row['user_id'] as string | null) ?? null,
    feature_name: row['feature_name'] as string,
    stats: (row['stats'] as Record<string, unknown> | null) ?? {},
    created_at: new Date(row['created_at'] as string | Date),
    updated_at: new Date(row['updated_at'] as string | Date),
  };
}

export class PgDetectionRepository implements DetectionRepository {
  public constructor(private readonly pool: Pool) {}

  public async insertSignal(input: {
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
    const id = input.id ?? crypto.randomUUID();
    const createdAt = input.created_at ?? new Date();
    const res = await this.pool.query(
      `INSERT INTO signals (
         id, project_id, user_id, entity_type, entity_id,
         detector, signal_type, probability, created_at, expires_at, evidence
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.user_id ?? null,
        input.entity_type ?? 'USER',
        input.entity_id ?? input.user_id ?? null,
        input.detector,
        input.signal_type,
        input.probability,
        createdAt.toISOString(),
        input.expires_at.toISOString(),
        JSON.stringify(input.evidence ?? {}),
      ],
    );
    return mapSignalRow(res.rows[0] as Record<string, unknown>);
  }

  public async listActiveSignals(
    projectId: string,
    userId: string,
    asOf: Date,
    maxAgeMinutes: number,
  ): Promise<SignalRow[]> {
    const cutoff = new Date(asOf.getTime() - maxAgeMinutes * 60_000);
    const res = await this.pool.query(
      `SELECT * FROM signals
       WHERE project_id = $1 AND user_id = $2
         AND created_at <= $3::timestamptz
         AND created_at >= $4::timestamptz
       ORDER BY created_at DESC`,
      [projectId, userId, asOf.toISOString(), cutoff.toISOString()],
    );
    return res.rows.map((r) => mapSignalRow(r as Record<string, unknown>));
  }

  public async listSignals(projectId: string, userId?: string): Promise<SignalRow[]> {
    if (userId) {
      const res = await this.pool.query(
        'SELECT * FROM signals WHERE project_id = $1 AND user_id = $2 ORDER BY created_at DESC',
        [projectId, userId],
      );
      return res.rows.map((r) => mapSignalRow(r as Record<string, unknown>));
    }
    const res = await this.pool.query(
      'SELECT * FROM signals WHERE project_id = $1 ORDER BY created_at DESC',
      [projectId],
    );
    return res.rows.map((r) => mapSignalRow(r as Record<string, unknown>));
  }

  public async insertRiskSnapshot(input: {
    id?: string;
    project_id: string;
    user_id: string;
    ts: Date;
    score: number;
    status: RiskStatus;
    reasons: RiskReason[];
  }): Promise<RiskSnapshotRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO risk_snapshots (id, project_id, user_id, ts, score, status, reasons)
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.user_id,
        input.ts.toISOString(),
        input.score,
        input.status,
        JSON.stringify(input.reasons),
      ],
    );
    return mapSnapshotRow(res.rows[0] as Record<string, unknown>);
  }

  public async listRiskSnapshots(
    projectId: string,
    userId: string,
    limit = 100,
  ): Promise<RiskSnapshotRow[]> {
    const res = await this.pool.query(
      `SELECT * FROM risk_snapshots
       WHERE project_id = $1 AND user_id = $2
       ORDER BY ts DESC
       LIMIT $3`,
      [projectId, userId, limit],
    );
    return res.rows.map((r) => mapSnapshotRow(r as Record<string, unknown>));
  }

  public async listLatestRiskSnapshotsAt(projectId: string, at: Date): Promise<RiskSnapshotRow[]> {
    const res = await this.pool.query(
      `SELECT DISTINCT ON (user_id) *
       FROM risk_snapshots
       WHERE project_id = $1 AND ts <= $2::timestamptz
       ORDER BY user_id, ts DESC, created_at DESC`,
      [projectId, at.toISOString()],
    );
    return res.rows.map((r) => mapSnapshotRow(r as Record<string, unknown>));
  }

  public async createAlert(input: {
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
    const id = input.id ?? crypto.randomUUID();
    const createdAt = input.created_at ?? new Date();
    const res = await this.pool.query(
      `INSERT INTO alerts (
         id, project_id, user_id, rule_or_detector, severity, title, reasons, state, created_at, updated_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $9)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.user_id ?? null,
        input.rule_or_detector,
        input.severity,
        input.title,
        JSON.stringify(input.reasons),
        input.state ?? 'open',
        createdAt.toISOString(),
      ],
    );
    return mapAlertRow(res.rows[0] as Record<string, unknown>);
  }

  public async getAlertById(projectId: string, alertId: string): Promise<AlertRow | null> {
    const res = await this.pool.query('SELECT * FROM alerts WHERE project_id = $1 AND id = $2', [
      projectId,
      alertId,
    ]);
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapAlertRow(row) : null;
  }

  public async listAlerts(
    projectId: string,
    filter?: { state?: AlertState; severity?: AlertSeverity; user_id?: string; at?: Date },
  ): Promise<AlertRow[]> {
    const conditions: string[] = ['project_id = $1'];
    const params: unknown[] = [projectId];
    let idx = 2;

    if (filter?.state) {
      conditions.push(`state = $${String(idx)}`);
      params.push(filter.state);
      idx += 1;
    }
    if (filter?.severity) {
      conditions.push(`severity = $${String(idx)}`);
      params.push(filter.severity);
      idx += 1;
    }
    if (filter?.user_id) {
      conditions.push(`user_id = $${String(idx)}`);
      params.push(filter.user_id);
      idx += 1;
    }
    if (filter?.at) {
      conditions.push(`created_at <= $${String(idx)}`);
      params.push(filter.at.toISOString());
    }

    const res = await this.pool.query(
      `SELECT * FROM alerts WHERE ${conditions.join(' AND ')} ORDER BY created_at DESC`,
      params,
    );
    return res.rows.map((r) => mapAlertRow(r as Record<string, unknown>));
  }

  public async updateAlertState(
    projectId: string,
    alertId: string,
    state: AlertState,
    updatedAt: Date = new Date(),
  ): Promise<AlertRow | null> {
    const res = await this.pool.query(
      `UPDATE alerts SET state = $3, updated_at = $4
       WHERE project_id = $1 AND id = $2
       RETURNING *`,
      [projectId, alertId, state, updatedAt.toISOString()],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapAlertRow(row) : null;
  }

  public async upsertBaseline(input: {
    id?: string;
    project_id: string;
    user_id: string | null;
    feature_name: string;
    stats: Record<string, unknown>;
    updated_at?: Date;
  }): Promise<BaselineRow> {
    const updatedAt = (input.updated_at ?? new Date()).toISOString();
    const id = input.id ?? crypto.randomUUID();

    if (input.user_id !== null) {
      const res = await this.pool.query(
        `INSERT INTO baselines (id, project_id, user_id, feature_name, stats, updated_at)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6)
         ON CONFLICT (project_id, user_id, feature_name) WHERE user_id IS NOT NULL
         DO UPDATE SET stats = EXCLUDED.stats, updated_at = EXCLUDED.updated_at
         RETURNING *`,
        [
          id,
          input.project_id,
          input.user_id,
          input.feature_name,
          JSON.stringify(input.stats),
          updatedAt,
        ],
      );
      return mapBaselineRow(res.rows[0] as Record<string, unknown>);
    }

    const res = await this.pool.query(
      `INSERT INTO baselines (id, project_id, user_id, feature_name, stats, updated_at)
       VALUES ($1, $2, NULL, $3, $4::jsonb, $5)
       ON CONFLICT (project_id, feature_name) WHERE user_id IS NULL
       DO UPDATE SET stats = EXCLUDED.stats, updated_at = EXCLUDED.updated_at
       RETURNING *`,
      [id, input.project_id, input.feature_name, JSON.stringify(input.stats), updatedAt],
    );
    return mapBaselineRow(res.rows[0] as Record<string, unknown>);
  }

  public async getBaseline(
    projectId: string,
    userId: string | null,
    featureName: string,
  ): Promise<BaselineRow | null> {
    const res =
      userId === null
        ? await this.pool.query(
            'SELECT * FROM baselines WHERE project_id = $1 AND user_id IS NULL AND feature_name = $2',
            [projectId, featureName],
          )
        : await this.pool.query(
            'SELECT * FROM baselines WHERE project_id = $1 AND user_id = $2 AND feature_name = $3',
            [projectId, userId, featureName],
          );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapBaselineRow(row) : null;
  }
}
