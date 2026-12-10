import crypto from 'node:crypto';
import type { RiskStatus, SuggestedAction, WebhookEventType } from '@watchtower/shared';
import { decryptSecret } from '../crypto/secrets.js';
import type { AlertRow, RepositoryRegistry, RiskReason, WebhookEndpointRow } from '../db/index.js';
import type { CandidateSignal } from '../detection/types.js';

export const WEBHOOK_RETRY_DELAYS_MS: readonly number[] = [
  10_000, // 10 seconds
  60_000, // 1 minute
  300_000, // 5 minutes
  1_800_000, // 30 minutes
  7_200_000, // 2 hours
];

export const WEBHOOK_MAX_TIMESTAMP_AGE_SECONDS = 300; // 5 minutes

export interface WebhookPayload {
  id: string;
  type: WebhookEventType;
  created_at: string;
  project_id: string;
  user: string;
  alert: {
    id: string;
    severity: string;
    title: string;
  };
  risk: {
    score: number;
    status: RiskStatus;
  };
  reasons: RiskReason[];
  suggested_action: SuggestedAction;
}

export function signWebhookPayload(
  rawBody: string,
  timestampSeconds: number,
  secret: string,
): string {
  return crypto
    .createHmac('sha256', secret)
    .update(`${String(timestampSeconds)}.${rawBody}`, 'utf8')
    .digest('hex');
}

export function verifyWebhookSignature(input: {
  rawBody: string;
  timestampHeader: string | undefined;
  signatureHeader: string | undefined;
  secret: string;
  nowSeconds?: number;
  maxAgeSeconds?: number;
}): boolean {
  if (!input.timestampHeader || !input.signatureHeader) return false;
  const ts = Number.parseInt(input.timestampHeader, 10);
  if (!Number.isFinite(ts)) return false;

  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const maxAge = input.maxAgeSeconds ?? WEBHOOK_MAX_TIMESTAMP_AGE_SECONDS;
  if (Math.abs(now - ts) > maxAge) {
    return false;
  }

  const expected = signWebhookPayload(input.rawBody, ts, input.secret);
  const actualBuf = Buffer.from(input.signatureHeader, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export function selectWebhookEventType(
  emittedSignals: readonly CandidateSignal[],
  previousStatus: RiskStatus,
  newStatus: RiskStatus,
): WebhookEventType | null {
  const signalTypes = new Set(emittedSignals.map((s) => s.signal_type));
  if (signalTypes.has('account_sharing_suspected')) return 'account_sharing_suspected';
  if (signalTypes.has('device_limit_exceeded')) return 'device_limit_exceeded';
  if (
    signalTypes.has('faster_than_realtime') ||
    signalTypes.has('sequential_sweep') ||
    signalTypes.has('automation_user_agent') ||
    signalTypes.has('seek_sweep') ||
    signalTypes.has('download_volume')
  ) {
    return 'scraping_suspected';
  }
  if (signalTypes.has('compromise_chain') || (newStatus === 'CRITICAL' && signalTypes.size > 0)) {
    return 'high_risk_login';
  }
  if (previousStatus !== newStatus) {
    return 'risk_status_changed';
  }
  if (emittedSignals.length > 0) {
    return 'high_risk_login';
  }
  return null;
}

export type TimerScheduler = (fn: () => void, delayMs: number) => unknown;

export interface WebhookDispatcherOptions {
  repos: RepositoryRegistry;
  encryptionKey: Buffer;
  fetchFn?: typeof fetch;
  nowFn?: () => number;
  scheduleFn?: TimerScheduler;
  retryDelaysMs?: readonly number[];
}

export class WebhookDispatcher {
  private readonly fetchFn: typeof fetch;
  private readonly nowFn: () => number;
  private readonly scheduleFn: TimerScheduler;
  private readonly retryDelaysMs: readonly number[];
  private readonly pendingPromises = new Set<Promise<void>>();

  public constructor(private readonly options: WebhookDispatcherOptions) {
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.scheduleFn =
      options.scheduleFn ??
      ((fn, delayMs) => {
        const timer = setTimeout(fn, delayMs);
        if (typeof (timer as { unref?: () => void }).unref === 'function') {
          (timer as { unref: () => void }).unref();
        }
        return timer;
      });
    this.retryDelaysMs = options.retryDelaysMs ?? WEBHOOK_RETRY_DELAYS_MS;
  }

  public async dispatchAlert(input: {
    projectId: string;
    eventType: WebhookEventType;
    externalUid: string;
    alert: AlertRow;
    risk: { score: number; status: RiskStatus; reasons: RiskReason[] };
    suggestedAction: SuggestedAction;
  }): Promise<number> {
    const endpoints = await this.options.repos.responseAndReports.listWebhookEndpoints(
      input.projectId,
    );
    const matching = endpoints.filter(
      (ep) =>
        ep.active && (ep.event_types.length === 0 || ep.event_types.includes(input.eventType)),
    );

    const payload: WebhookPayload = {
      id: crypto.randomUUID(),
      type: input.eventType,
      created_at: new Date(this.nowFn()).toISOString(),
      project_id: input.projectId,
      user: input.externalUid,
      alert: {
        id: input.alert.id,
        severity: input.alert.severity,
        title: input.alert.title,
      },
      risk: {
        score: input.risk.score,
        status: input.risk.status,
      },
      reasons: input.risk.reasons,
      suggested_action: input.suggestedAction,
    };

    const deliveries = matching.map((endpoint) =>
      this.attemptDelivery(endpoint, input.alert.id, payload, 1),
    );
    await Promise.all(deliveries);
    return matching.length;
  }

  public async sendRawTest(
    endpoint: WebhookEndpointRow,
    alertId: string,
    payload: WebhookPayload,
  ): Promise<void> {
    await this.attemptDelivery(endpoint, alertId, payload, 1);
  }

  private async attemptDelivery(
    endpoint: WebhookEndpointRow,
    alertId: string,
    payload: WebhookPayload,
    attempt: number,
  ): Promise<void> {
    const rawBody = JSON.stringify(payload);
    const nowMs = this.nowFn();
    const timestampSeconds = Math.floor(nowMs / 1000);
    const secret = decryptSecret(endpoint.secret_encrypted, this.options.encryptionKey);
    const signature = signWebhookPayload(rawBody, timestampSeconds, secret);

    let statusCode: number | null;
    let succeeded: boolean;

    try {
      const response = await this.fetchFn(endpoint.url, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-watchtower-timestamp': String(timestampSeconds),
          'x-watchtower-signature': signature,
        },
        body: rawBody,
      });
      statusCode = response.status;
      succeeded = response.status >= 200 && response.status < 300;
    } catch {
      statusCode = null;
      succeeded = false;
    }

    if (succeeded) {
      await this.options.repos.responseAndReports.recordWebhookDelivery({
        project_id: endpoint.project_id,
        endpoint_id: endpoint.id,
        alert_id: alertId,
        attempt,
        status_code: statusCode,
        next_retry_at: null,
        delivered_at: new Date(this.nowFn()),
      });
      return;
    }

    const retryIndex = attempt - 1;
    const retryDelayMs = this.retryDelaysMs[retryIndex];
    const nextRetryAt = retryDelayMs !== undefined ? new Date(this.nowFn() + retryDelayMs) : null;

    await this.options.repos.responseAndReports.recordWebhookDelivery({
      project_id: endpoint.project_id,
      endpoint_id: endpoint.id,
      alert_id: alertId,
      attempt,
      status_code: statusCode,
      next_retry_at: nextRetryAt,
      delivered_at: null,
    });

    if (retryDelayMs !== undefined) {
      this.scheduleFn(() => {
        const job = this.attemptDelivery(endpoint, alertId, payload, attempt + 1).finally(() => {
          this.pendingPromises.delete(job);
        });
        this.pendingPromises.add(job);
      }, retryDelayMs);
    }
  }

  public async flushPendingRetries(): Promise<void> {
    if (this.pendingPromises.size === 0) return;
    await Promise.all([...this.pendingPromises]);
  }
}
