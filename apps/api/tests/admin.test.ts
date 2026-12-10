import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  buildApp,
  createInMemoryRepositories,
  DetectionEngine,
  ensureDefaultAdminUser,
  FixtureResolver,
  GraphService,
  hashPassword,
  InMemoryRateLimiter,
  parseEncryptionKey,
  processStoredEvent,
  ResponseCoordinator,
  type HealthChecker,
} from '../src/index.js';

const TEST_ENC_KEY = parseEncryptionKey(
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
);

function createHealthOk(): HealthChecker {
  return {
    checkDatabase: () => Promise.resolve(true),
    checkRedis: () => Promise.resolve(true),
    checkMlService: () => Promise.resolve(false),
  };
}

function extractCookieHeader(setCookie: string | string[] | undefined): string {
  const arr = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  const session = arr.find((c) => c.startsWith('watchtower_session='));
  return session ? (session.split(';')[0] ?? '') : '';
}

describe('Admin API routes & seed', () => {
  it('hashes and verifies passwords, seeds idempotently, and serves dashboard API endpoints', async () => {
    const repos = createInMemoryRepositories();
    const tNow = new Date('2026-12-10T10:00:00.000Z');
    const graphService = new GraphService(repos);
    const detectionEngine = new DetectionEngine(repos);
    const coordinator = new ResponseCoordinator({
      repos,
      detectionEngine,
      graphService,
    });

    const firstSeed = await ensureDefaultAdminUser({
      repos,
      encryptionKey: TEST_ENC_KEY,
      email: 'ops@watchtower.test',
      password: 'StrongPassword!123',
      projectName: 'Ops Project',
    });
    expect(firstSeed.created).toBe(true);
    expect(firstSeed.pkPlain?.startsWith('pk_')).toBe(true);
    expect(firstSeed.skPlain?.startsWith('sk_')).toBe(true);

    const secondSeed = await ensureDefaultAdminUser({
      repos,
      encryptionKey: TEST_ENC_KEY,
      email: 'ops@watchtower.test',
      password: 'StrongPassword!123',
      projectName: 'Ops Project',
    });
    expect(secondSeed.created).toBe(false);
    expect(secondSeed.project.id).toBe(firstSeed.project.id);

    const directHash = await hashPassword('AnotherPass');
    expect(directHash.startsWith('$argon2id$')).toBe(true);

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: createHealthOk(),
      encryptionKey: TEST_ENC_KEY,
      jwtSecret: 'test-admin-jwt-secret',
      nodeEnv: 'test',
      graphService,
      nowFn: () => tNow,
      onEventStored: async (ev) => {
        await processStoredEvent(repos, ev.project_id, ev.id, {
          onEventProcessed: async (stored) => {
            await coordinator.handleProcessedEvent(stored);
          },
        });
      },
    });

    try {
      // Unauthenticated request blocked
      const unauthRes = await app.inject({ method: 'GET', url: '/api/auth/me' });
      expect(unauthRes.statusCode).toBe(401);

      // Login
      const loginRes = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: { email: 'ops@watchtower.test', password: 'StrongPassword!123' },
      });
      expect(loginRes.statusCode).toBe(200);
      let cookie = extractCookieHeader(loginRes.headers['set-cookie']);
      expect(cookie).toContain('watchtower_session=');

      const loginJson = loginRes.json<{
        admin: { email: string };
        projects: Array<{ id: string; name: string }>;
      }>();
      expect(loginJson.admin.email).toBe('ops@watchtower.test');
      expect(loginJson.projects).toHaveLength(1);
      const projectId = firstSeed.project.id;

      // Create second project
      const createProjRes = await app.inject({
        method: 'POST',
        url: '/api/projects',
        headers: { cookie },
        payload: { name: 'Second App' },
      });
      expect(createProjRes.statusCode).toBe(201);
      const nextCookie = extractCookieHeader(createProjRes.headers['set-cookie']);
      if (nextCookie) cookie = nextCookie;
      const createProjBody = createProjRes.json<{
        project: { id: string; name: string };
        keys: { pk: string; sk: string };
      }>();
      expect(createProjBody.project.name).toBe('Second App');
      expect(createProjBody.keys.pk.startsWith('pk_')).toBe(true);
      expect(createProjBody.keys.sk.startsWith('sk_')).toBe(true);

      // Rotate key & revoke key
      const createKeyRes = await app.inject({
        method: 'POST',
        url: `/api/projects/${projectId}/keys`,
        headers: { cookie },
        payload: { kind: 'pk', allowed_origins: ['http://localhost:5173'] },
      });
      expect(createKeyRes.statusCode).toBe(201);
      const createdKey = createKeyRes.json<{ key: { id: string }; raw_key: string }>();
      expect(createdKey.raw_key.startsWith('pk_')).toBe(true);

      const listKeysRes = await app.inject({
        method: 'GET',
        url: `/api/projects/${projectId}/keys`,
        headers: { cookie },
      });
      expect(listKeysRes.statusCode).toBe(200);
      expect(listKeysRes.json<{ keys: unknown[] }>().keys.length).toBeGreaterThanOrEqual(3);

      const revokeRes = await app.inject({
        method: 'DELETE',
        url: `/api/keys/${createdKey.key.id}`,
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(revokeRes.statusCode).toBe(200);

      // Settings GET & PUT
      const settingsRes = await app.inject({
        method: 'PUT',
        url: `/api/projects/${projectId}/settings`,
        headers: { cookie },
        payload: {
          ...DEFAULT_PROJECT_SETTINGS,
          privacy: { ...DEFAULT_PROJECT_SETTINGS.privacy, raw_ip_retention_days: 14 },
        },
      });
      expect(settingsRes.statusCode).toBe(200);

      // Actions fail with 403 when writeback disabled
      const disabledActionRes = await app.inject({
        method: 'POST',
        url: '/api/actions/revoke-sessions',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice' },
      });
      expect(disabledActionRes.statusCode).toBe(403);

      // Ingest events via pk_ so pipeline, graph, detection & alerts populate real data
      for (let i = 0; i < 6; i++) {
        const ingestRes = await app.inject({
          method: 'POST',
          url: '/v1/events',
          headers: {
            authorization: `Bearer ${firstSeed.pkPlain ?? ''}`,
            origin: 'http://localhost:5173',
          },
          payload: {
            events: [
              {
                event_id: crypto.randomUUID(),
                type: 'login_failed',
                timestamp: new Date(tNow.getTime() - (6 - i) * 5_000).toISOString(),
                external_uid: 'victim_alice',
                session_id: 'sess-adm-1',
                device_id: 'dev-adm-1',
                status: 'failed',
                source: 'sdk',
              },
            ],
          },
        });
        expect(ingestRes.statusCode).toBe(200);
        expect(ingestRes.json<{ accepted: number }>().accepted).toBe(1);
      }

      // Overview connected + risk metrics
      const overviewRes = await app.inject({
        method: 'GET',
        url: '/api/overview',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(overviewRes.statusCode).toBe(200);
      const overview = overviewRes.json<{
        connected: boolean;
        total_events: number;
        top_risky_users: Array<{ external_uid: string; current_risk: number }>;
      }>();
      expect(overview.connected).toBe(true);
      expect(overview.total_events).toBe(6);
      expect(overview.top_risky_users[0]?.external_uid).toBe('victim_alice');
      expect((overview.top_risky_users[0]?.current_risk ?? 0) >= 30).toBe(true);

      // Graph default & pure replay mode
      const graphLiveRes = await app.inject({
        method: 'GET',
        url: '/api/graph',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(graphLiveRes.statusCode).toBe(200);
      const liveGraph = graphLiveRes.json<{ nodes: Array<{ type: string; label: string }> }>();
      expect(liveGraph.nodes.some((n) => n.type === 'USER' && n.label === 'victim_alice')).toBe(
        true,
      );

      const earlyIso = new Date(tNow.getTime() - 120_000).toISOString();
      const graphReplayEarly = await app.inject({
        method: 'GET',
        url: `/api/graph?at=${encodeURIComponent(earlyIso)}`,
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(graphReplayEarly.statusCode).toBe(200);
      expect(graphReplayEarly.json<{ nodes: unknown[] }>().nodes).toHaveLength(0);

      // Users list & investigation detail
      const usersRes = await app.inject({
        method: 'GET',
        url: '/api/users?q=alice',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(usersRes.statusCode).toBe(200);
      expect(usersRes.json<{ users: Array<{ external_uid: string }> }>().users).toHaveLength(1);

      const detailRes = await app.inject({
        method: 'GET',
        url: '/api/users/victim_alice',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(detailRes.statusCode).toBe(200);
      const detail = detailRes.json<{
        user: { external_uid: string };
        reasons: unknown[];
        events: unknown[];
        alerts: Array<{ id: string }>;
      }>();
      expect(detail.user.external_uid).toBe('victim_alice');
      expect(detail.reasons.length).toBeGreaterThan(0);
      expect(detail.events).toHaveLength(6);

      // Alerts list & false_positive bumps Rule R1 threshold
      const alertsRes = await app.inject({
        method: 'GET',
        url: '/api/alerts',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(alertsRes.statusCode).toBe(200);
      const alertId = alertsRes.json<{ alerts: Array<{ id: string }> }>().alerts[0]?.id;
      expect(alertId).toBeTruthy();

      const patchAlertRes = await app.inject({
        method: 'PATCH',
        url: `/api/alerts/${alertId ?? ''}`,
        headers: { cookie, 'x-project-id': projectId },
        payload: { state: 'false_positive' },
      });
      expect(patchAlertRes.statusCode).toBe(200);
      expect(patchAlertRes.json<{ alert: { state: string } }>().alert.state).toBe('false_positive');

      const updatedSettingsRes = await app.inject({
        method: 'GET',
        url: `/api/projects/${projectId}/settings`,
        headers: { cookie },
      });
      const updatedSettings = updatedSettingsRes.json<{
        settings: { thresholds: { r1_repeated_failed_logins: { count: number } } };
      }>().settings;
      expect(updatedSettings.thresholds.r1_repeated_failed_logins.count).toBe(
        DEFAULT_PROJECT_SETTINGS.thresholds.r1_repeated_failed_logins.count + 1,
      );

      // Webhooks list/create
      const whCreateRes = await app.inject({
        method: 'POST',
        url: '/api/webhooks',
        headers: { cookie, 'x-project-id': projectId },
        payload: { url: 'https://example.com/hook', event_types: ['high_risk_login'] },
      });
      expect(whCreateRes.statusCode).toBe(201);

      const whListRes = await app.inject({
        method: 'GET',
        url: '/api/webhooks',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(whListRes.statusCode).toBe(200);
      expect(whListRes.json<{ webhooks: unknown[] }>().webhooks).toHaveLength(1);

      const cpRes = await app.inject({
        method: 'GET',
        url: '/api/content-protection',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(cpRes.statusCode).toBe(200);
      const cpBody = cpRes.json<{
        device_limit: number | null;
        sharing_suspects: unknown[];
        scraping_alerts: unknown[];
        user_devices: unknown[];
      }>();
      expect(cpBody.device_limit).toBeNull();
      expect(cpBody.user_devices).toHaveLength(1);

      // Reports generate, list, and PDF export
      const genReportRes = await app.inject({
        method: 'POST',
        url: '/api/reports/generate',
        headers: { cookie, 'x-project-id': projectId },
        payload: { period_days: 7 },
      });
      expect(genReportRes.statusCode).toBe(201);
      const genReport = genReportRes.json<{
        report: { id: string; summary_text: string; metrics: { active_users: number } };
      }>().report;
      expect(genReport.summary_text.length).toBeGreaterThan(20);
      expect(genReport.metrics.active_users).toBe(1);

      const listReportsRes = await app.inject({
        method: 'GET',
        url: '/api/reports',
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(listReportsRes.statusCode).toBe(200);
      expect(listReportsRes.json<{ reports: unknown[] }>().reports).toHaveLength(1);

      const pdfRes = await app.inject({
        method: 'GET',
        url: `/api/reports/${genReport.id}/pdf`,
        headers: { cookie, 'x-project-id': projectId },
      });
      expect(pdfRes.statusCode).toBe(200);
      expect(pdfRes.headers['content-type']).toContain('application/pdf');
      expect(pdfRes.body.startsWith('%PDF-1.4')).toBe(true);

      // Logout clears cookie
      const logoutRes = await app.inject({ method: 'POST', url: '/api/auth/logout' });
      expect(logoutRes.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });
});
