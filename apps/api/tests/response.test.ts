import crypto from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  buildApp,
  computeSuggestedAction,
  createInMemoryRepositories,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  IngestionService,
  InlineEventQueue,
  InMemoryRateLimiter,
  parseEncryptionKey,
  RealtimeHub,
  ResponseCoordinator,
  SESSION_COOKIE_NAME,
  signAdminSessionJwt,
  signWebhookPayload,
  StaticHealthChecker,
  verifyWebhookSignature,
  WEBHOOK_RETRY_DELAYS_MS,
  WebhookDispatcher,
} from '../src/index.js';

const TEST_ENC_KEY = parseEncryptionKey(
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
);
const TEST_JWT_SECRET = 'phase6-unit-test-jwt-secret-key';

describe('Phase 6: Suggested actions, Webhooks, Decision API, and WebSocket', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('computes suggested actions by risk score and 7-day sharing repetition', () => {
    const now = new Date('2026-12-10T10:00:00.000Z');
    expect(computeSuggestedAction(0, [], now)).toBe('none');
    expect(computeSuggestedAction(29, [], now)).toBe('none');
    expect(computeSuggestedAction(30, [], now)).toBe('warn');
    expect(computeSuggestedAction(50, [], now)).toBe('challenge');
    expect(computeSuggestedAction(70, [], now)).toBe('limit');

    const oneShare = [
      { signal_type: 'account_sharing_suspected', created_at: new Date(now.getTime() - 1000) },
    ];
    expect(computeSuggestedAction(10, oneShare, now)).toBe('warn');

    const twoShares = [
      ...oneShare,
      { signal_type: 'account_sharing_suspected', created_at: new Date(now.getTime() - 2000) },
    ];
    expect(computeSuggestedAction(10, twoShares, now)).toBe('challenge');

    const threeShares = [
      ...twoShares,
      { signal_type: 'account_sharing_suspected', created_at: new Date(now.getTime() - 3000) },
    ];
    expect(computeSuggestedAction(10, threeShares, now)).toBe('limit');
  });

  it('signs and verifies HMAC webhook payloads and rejects wrong secret or stale timestamp', () => {
    const body = JSON.stringify({ id: 'evt-1', type: 'high_risk_login' });
    const ts = 1796850000;
    const secret = 'whsec_test_12345';
    const sig = signWebhookPayload(body, ts, secret);

    expect(
      verifyWebhookSignature({
        rawBody: body,
        timestampHeader: String(ts),
        signatureHeader: sig,
        secret,
        nowSeconds: ts + 30,
      }),
    ).toBe(true);

    expect(
      verifyWebhookSignature({
        rawBody: body,
        timestampHeader: String(ts),
        signatureHeader: sig,
        secret: 'wrong_secret',
        nowSeconds: ts + 30,
      }),
    ).toBe(false);

    // Timestamp older than 5 minutes (301s) must be rejected
    expect(
      verifyWebhookSignature({
        rawBody: body,
        timestampHeader: String(ts),
        signatureHeader: sig,
        secret,
        nowSeconds: ts + 301,
      }),
    ).toBe(false);
  });

  it('schedules 5 retries on HTTP 500 using fake clock, logs every attempt, and stops on 2xx', async () => {
    vi.useFakeTimers();
    const startMs = Date.parse('2026-12-10T10:00:00.000Z');
    vi.setSystemTime(startMs);

    const repos = createInMemoryRepositories();
    const project = await repos.projects.createProject({
      name: 'Webhook Retry App',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const endpoint = await repos.responseAndReports.createWebhookEndpoint({
      project_id: project.id,
      url: 'https://receiver.example/webhook',
      secret_encrypted: encryptSecret('whsec_retry_secret', TEST_ENC_KEY),
      event_types: ['high_risk_login'],
      active: true,
    });

    const alert = await repos.detection.createAlert({
      project_id: project.id,
      rule_or_detector: 'rule_r4',
      severity: 'critical',
      title: 'Compromise chain',
      reasons: [],
    });

    // Case 1: Always returns 500 -> initial attempt + 5 scheduled retries = 6 logged attempts
    let calls500 = 0;
    const dispatcherFail = new WebhookDispatcher({
      repos,
      encryptionKey: TEST_ENC_KEY,
      nowFn: () => Date.now(),
      fetchFn: () => {
        calls500 += 1;
        return Promise.resolve(new Response('Server Error', { status: 500 }));
      },
    });

    await dispatcherFail.dispatchAlert({
      projectId: project.id,
      eventType: 'high_risk_login',
      externalUid: 'alice',
      alert,
      risk: { score: 85, status: 'CRITICAL', reasons: [] },
      suggestedAction: 'limit',
    });

    for (const delay of WEBHOOK_RETRY_DELAYS_MS) {
      await vi.advanceTimersByTimeAsync(delay);
    }
    await dispatcherFail.flushPendingRetries();

    expect(calls500).toBe(6);
    const failDeliveries = await repos.responseAndReports.listWebhookDeliveries(
      project.id,
      alert.id,
    );
    expect(failDeliveries).toHaveLength(6);
    expect(failDeliveries.map((d) => d.attempt)).toEqual([1, 2, 3, 4, 5, 6]);
    expect(failDeliveries.every((d) => d.status_code === 500 && d.delivered_at === null)).toBe(
      true,
    );

    // Case 2: 500 on attempt 1, then 200 on attempt 2 -> stops retries after attempt 2
    const alert2 = await repos.detection.createAlert({
      project_id: project.id,
      rule_or_detector: 'rule_r1',
      severity: 'high',
      title: 'Brute force',
      reasons: [],
    });
    let callsRecover = 0;
    const dispatcherRecover = new WebhookDispatcher({
      repos,
      encryptionKey: TEST_ENC_KEY,
      nowFn: () => Date.now(),
      fetchFn: () => {
        callsRecover += 1;
        return Promise.resolve(new Response('ok', { status: callsRecover === 1 ? 500 : 200 }));
      },
    });

    await dispatcherRecover.dispatchAlert({
      projectId: project.id,
      eventType: 'high_risk_login',
      externalUid: 'bob',
      alert: alert2,
      risk: { score: 60, status: 'SUSPICIOUS', reasons: [] },
      suggestedAction: 'challenge',
    });
    expect(callsRecover).toBe(1);

    await vi.advanceTimersByTimeAsync(WEBHOOK_RETRY_DELAYS_MS[0] ?? 10_000);
    await vi.advanceTimersByTimeAsync(WEBHOOK_RETRY_DELAYS_MS[1] ?? 60_000);
    await dispatcherRecover.flushPendingRetries();

    expect(callsRecover).toBe(2);
    const recoverDeliveries = await repos.responseAndReports.listWebhookDeliveries(
      project.id,
      alert2.id,
    );
    expect(recoverDeliveries).toHaveLength(2);
    expect(recoverDeliveries[0]?.status_code).toBe(500);
    expect(recoverDeliveries[1]?.status_code).toBe(200);
    expect(recoverDeliveries[1]?.delivered_at).not.toBeNull();
    expect(endpoint.id).toBeDefined();
  });

  it('serves Decision API endpoints in under 100ms with sk_ key enforcement', async () => {
    const repos = createInMemoryRepositories();
    const fixedNow = new Date('2026-12-10T10:02:00.000Z');
    const project = await repos.projects.createProject({
      name: 'Decision API App',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const pk = generateApiKey('pk');
    const sk = generateApiKey('sk');
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: pk.keyHash,
      prefix: pk.prefix,
    });
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'sk',
      key_hash: sk.keyHash,
      prefix: sk.prefix,
    });

    const engine = new DetectionEngine(repos);
    const queue = new InlineEventQueue(repos, {
      onEventProcessed: async (event) => {
        await engine.processEvent(event);
      },
    });
    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: new StaticHealthChecker(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      nowFn: () => fixedNow,
      onEventStored: async (ev) => {
        await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });

    const baseMs = fixedNow.getTime() - 90_000;
    await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: {
        authorization: `Bearer ${pk.rawKey}`,
        'x-debug-ip': '203.0.113.10',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
      },
      payload: {
        events: [
          {
            event_id: crypto.randomUUID(),
            type: 'login_failed',
            timestamp: new Date(baseMs).toISOString(),
            external_uid: 'alice',
            session_id: 's1',
            device_id: 'd1',
            status: 'failed',
            error_code: 'auth/wrong-password',
            source: 'sdk',
          },
          {
            event_id: crypto.randomUUID(),
            type: 'login_success',
            timestamp: new Date(baseMs + 20_000).toISOString(),
            external_uid: 'alice',
            session_id: 's2',
            device_id: 'd1',
            status: 'ok',
            source: 'sdk',
          },
          {
            event_id: crypto.randomUUID(),
            type: 'resource_access',
            timestamp: new Date(baseMs + 90_000).toISOString(),
            external_uid: 'alice',
            session_id: 's2',
            device_id: 'd1',
            resource: 'config/settings',
            status: 'ok',
            source: 'sdk',
          },
        ],
      },
    });

    // pk_ key must be rejected with 403 on decision API
    const pkAttempt = await app.inject({
      method: 'GET',
      url: '/v1/users/alice/risk',
      headers: { authorization: `Bearer ${pk.rawKey}` },
    });
    expect(pkAttempt.statusCode).toBe(403);

    // sk_ key returns full risk + devices under 100ms
    const tStart = performance.now();
    const riskRes = await app.inject({
      method: 'GET',
      url: '/v1/users/alice/risk',
      headers: { authorization: `Bearer ${sk.rawKey}` },
    });
    const elapsedMs = performance.now() - tStart;
    expect(elapsedMs).toBeLessThan(100);
    expect(riskRes.statusCode).toBe(200);
    const riskJson = riskRes.json<{
      score: number;
      status: string;
      suggested_action: string;
      reasons: Array<{ signal: string; probability: number; summary: string }>;
      sharing_score: number;
      active_devices: number;
    }>();
    expect(riskJson.score).toBe(85);
    expect(riskJson.status).toBe('CRITICAL');
    expect(riskJson.suggested_action).toBe('limit');
    expect(riskJson.reasons[0]?.signal).toBe('compromise_chain');
    expect(riskJson.active_devices).toBe(1);

    const devicesRes = await app.inject({
      method: 'GET',
      url: '/v1/users/alice/devices',
      headers: { authorization: `Bearer ${sk.rawKey}` },
    });
    expect(devicesRes.statusCode).toBe(200);
    const devJson = devicesRes.json<{
      devices: Array<{
        device_key: string;
        browser: string;
        last_city: string;
        active_now: boolean;
      }>;
    }>();
    expect(devJson.devices).toHaveLength(1);
    expect(devJson.devices[0]?.browser).toBe('Chrome');
    expect(devJson.devices[0]?.last_city).toBe('Pune');
    expect(devJson.devices[0]?.active_now).toBe(true);

    await app.close();
  });

  it('delivers WebSocket risk_update and alert_created strictly scoped per project', async () => {
    const repos = createInMemoryRepositories();
    const projectA = await repos.projects.createProject({
      name: 'WS Tenant A',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });
    const projectB = await repos.projects.createProject({
      name: 'WS Tenant B',
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });

    const realtimeHub = new RealtimeHub(TEST_JWT_SECRET);
    const engine = new DetectionEngine(repos);
    const graphService = new GraphService(repos);
    const coordinator = new ResponseCoordinator({
      repos,
      detectionEngine: engine,
      graphService,
      realtimeHub,
    });

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: new StaticHealthChecker(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      realtimeHub,
    });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    const wsBase = address.replace('http://', 'ws://');

    const tokenA = await signAdminSessionJwt(
      { sub: 'admin-a', email: 'a@test', role: 'owner', project_ids: [projectA.id] },
      TEST_JWT_SECRET,
    );
    const tokenB = await signAdminSessionJwt(
      { sub: 'admin-b', email: 'b@test', role: 'owner', project_ids: [projectB.id] },
      TEST_JWT_SECRET,
    );

    const wsA = new WebSocket(`${wsBase}/ws?project_id=${projectA.id}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${tokenA}` },
    });
    const wsB = new WebSocket(`${wsBase}/ws?project_id=${projectB.id}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${tokenB}` },
    });

    try {
      await Promise.all([
        new Promise<void>((resolve) => {
          wsA.once('open', () => {
            resolve();
          });
        }),
        new Promise<void>((resolve) => {
          wsB.once('open', () => {
            resolve();
          });
        }),
      ]);

      const msgsA: Array<{ type: string; project_id: string }> = [];
      const msgsB: Array<{ type: string; project_id: string }> = [];
      const decodeWs = (data: WebSocket.RawData): string =>
        Buffer.isBuffer(data)
          ? data.toString('utf8')
          : Array.isArray(data)
            ? Buffer.concat(data).toString('utf8')
            : Buffer.from(data).toString('utf8');

      wsA.on('message', (data) => {
        msgsA.push(JSON.parse(decodeWs(data)) as { type: string; project_id: string });
      });
      wsB.on('message', (data) => {
        msgsB.push(JSON.parse(decodeWs(data)) as { type: string; project_id: string });
      });

      const ingestion = new IngestionService({
        repos,
        geoResolver: new FixtureResolver(),
        encryptionKey: TEST_ENC_KEY,
        onEventStored: async (ev) => {
          await coordinator.handleProcessedEvent(ev);
        },
      });

      const baseMs = Date.now() - 30_000;
      await ingestion.ingestBatch({
        project: projectA,
        clientIp: '203.0.113.10',
        userAgent: 'Chrome',
        rawEvents: [
          {
            event_id: crypto.randomUUID(),
            type: 'login_failed',
            timestamp: new Date(baseMs).toISOString(),
            external_uid: 'ws-alice',
            session_id: 's1',
            device_id: 'd1',
            source: 'sdk',
          },
          {
            event_id: crypto.randomUUID(),
            type: 'login_success',
            timestamp: new Date(baseMs + 5000).toISOString(),
            external_uid: 'ws-alice',
            session_id: 's2',
            device_id: 'd1',
            source: 'sdk',
          },
          {
            event_id: crypto.randomUUID(),
            type: 'resource_access',
            timestamp: new Date(baseMs + 10_000).toISOString(),
            external_uid: 'ws-alice',
            session_id: 's2',
            device_id: 'd1',
            resource: 'config/settings',
            source: 'sdk',
          },
        ],
      });

      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(msgsA.some((m) => m.type === 'risk_update' && m.project_id === projectA.id)).toBe(
        true,
      );
      expect(msgsA.some((m) => m.type === 'alert_created' && m.project_id === projectA.id)).toBe(
        true,
      );
      expect(msgsB).toHaveLength(0);
    } finally {
      wsA.close();
      wsB.close();
      await app.close();
    }
  });
});
