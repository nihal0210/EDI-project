import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type { WebhookEventType } from '@watchtower/shared';
import type { ResponseAndReportsRepository } from '../interfaces.js';
import type { ReportRow, WebhookDeliveryRow, WebhookEndpointRow } from '../types.js';

function mapWebhookEndpointRow(row: Record<string, unknown>): WebhookEndpointRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    url: row['url'] as string,
    secret_encrypted: row['secret_encrypted'] as string,
    event_types: (row['event_types'] as WebhookEventType[] | null) ?? [],
    active: Boolean(row['active']),
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapWebhookDeliveryRow(row: Record<string, unknown>): WebhookDeliveryRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    endpoint_id: row['endpoint_id'] as string,
    alert_id: row['alert_id'] as string,
    attempt: Number(row['attempt']),
    status_code:
      row['status_code'] !== null && row['status_code'] !== undefined
        ? Number(row['status_code'])
        : null,
    next_retry_at: row['next_retry_at'] ? new Date(row['next_retry_at'] as string | Date) : null,
    delivered_at: row['delivered_at'] ? new Date(row['delivered_at'] as string | Date) : null,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapReportRow(row: Record<string, unknown>): ReportRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    period_start: new Date(row['period_start'] as string | Date),
    period_end: new Date(row['period_end'] as string | Date),
    metrics: (row['metrics'] as Record<string, unknown> | null) ?? {},
    summary_text: row['summary_text'] as string,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

export class PgResponseAndReportsRepository implements ResponseAndReportsRepository {
  public constructor(private readonly pool: Pool) {}

  public async createWebhookEndpoint(input: {
    id?: string;
    project_id: string;
    url: string;
    secret_encrypted: string;
    event_types: WebhookEventType[];
    active?: boolean;
  }): Promise<WebhookEndpointRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO webhook_endpoints (id, project_id, url, secret_encrypted, event_types, active)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.url,
        input.secret_encrypted,
        input.event_types,
        input.active ?? true,
      ],
    );
    return mapWebhookEndpointRow(res.rows[0] as Record<string, unknown>);
  }

  public async listWebhookEndpoints(projectId: string): Promise<WebhookEndpointRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM webhook_endpoints WHERE project_id = $1 ORDER BY created_at ASC',
      [projectId],
    );
    return res.rows.map((r) => mapWebhookEndpointRow(r as Record<string, unknown>));
  }

  public async recordWebhookDelivery(input: {
    id?: string;
    project_id: string;
    endpoint_id: string;
    alert_id: string;
    attempt: number;
    status_code?: number | null;
    next_retry_at?: Date | null;
    delivered_at?: Date | null;
  }): Promise<WebhookDeliveryRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO webhook_deliveries (
         id, project_id, endpoint_id, alert_id, attempt, status_code, next_retry_at, delivered_at
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.endpoint_id,
        input.alert_id,
        input.attempt,
        input.status_code ?? null,
        input.next_retry_at ? input.next_retry_at.toISOString() : null,
        input.delivered_at ? input.delivered_at.toISOString() : null,
      ],
    );
    return mapWebhookDeliveryRow(res.rows[0] as Record<string, unknown>);
  }

  public async listWebhookDeliveries(
    projectId: string,
    alertId?: string,
  ): Promise<WebhookDeliveryRow[]> {
    if (alertId) {
      const res = await this.pool.query(
        'SELECT * FROM webhook_deliveries WHERE project_id = $1 AND alert_id = $2 ORDER BY attempt ASC',
        [projectId, alertId],
      );
      return res.rows.map((r) => mapWebhookDeliveryRow(r as Record<string, unknown>));
    }
    const res = await this.pool.query(
      'SELECT * FROM webhook_deliveries WHERE project_id = $1 ORDER BY created_at DESC',
      [projectId],
    );
    return res.rows.map((r) => mapWebhookDeliveryRow(r as Record<string, unknown>));
  }

  public async createReport(input: {
    id?: string;
    project_id: string;
    period_start: Date;
    period_end: Date;
    metrics: Record<string, unknown>;
    summary_text: string;
  }): Promise<ReportRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO reports (id, project_id, period_start, period_end, metrics, summary_text)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6)
       RETURNING *`,
      [
        id,
        input.project_id,
        input.period_start.toISOString(),
        input.period_end.toISOString(),
        JSON.stringify(input.metrics),
        input.summary_text,
      ],
    );
    return mapReportRow(res.rows[0] as Record<string, unknown>);
  }

  public async listReports(projectId: string): Promise<ReportRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM reports WHERE project_id = $1 ORDER BY period_end DESC',
      [projectId],
    );
    return res.rows.map((r) => mapReportRow(r as Record<string, unknown>));
  }
}
