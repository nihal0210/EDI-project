import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, expect } from '@playwright/test';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { createServer as createViteServer, type ViteDevServer } from 'vite';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  ensureDefaultAdminUser,
  FixtureResolver,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
  RealtimeHub,
} from '@watchtower/api';

function loadRootEnvVars(): Record<string, string> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../../.env');
  const vars: Record<string, string> = {};
  if (!fs.existsSync(envPath)) return vars;
  for (const rawLine of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    const val = line.slice(eqIdx + 1).trim();
    vars[key] = val;
  }
  return vars;
}

test.describe('Phase 7 Dashboard E2E', () => {
  let pool: Pool;
  let redis: Redis;
  let queue: BullMqEventQueue;
  let appClose: () => Promise<void>;
  let viteServer: ViteDevServer;
  let baseUrl = '';
  let apiUrl = '';
  let adminEmail = '';
  let adminPassword = '';
  let pkPlain = '';
  let projectId = '';

  test.beforeAll(async () => {
    const envVars = loadRootEnvVars();
    const databaseUrl =
      process.env['DATABASE_URL'] ??
      envVars['DATABASE_URL'] ??
      'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? envVars['REDIS_URL'] ?? 'redis://localhost:6379';
    const encHex =
      process.env['APP_ENCRYPTION_KEY'] ??
      envVars['APP_ENCRYPTION_KEY'] ??
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const jwtSecret =
      process.env['SESSION_JWT_SECRET'] ??
      envVars['SESSION_JWT_SECRET'] ??
      'watchtower-e2e-jwt-secret';

    pool = new Pool({ connectionString: databaseUrl });
    redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);
    const encryptionKey = parseEncryptionKey(encHex);

    const runId = crypto.randomUUID().slice(0, 8);
    adminEmail = `e2e-${runId}@watchtower.test`;
    adminPassword = `E2ePass!${runId}`;
    const seeded = await ensureDefaultAdminUser({
      repos,
      encryptionKey,
      email: adminEmail,
      password: adminPassword,
      projectName: `E2E Project ${runId}`,
    });
    projectId = seeded.project.id;
    pkPlain = seeded.pkPlain ?? '';
    expect(pkPlain.startsWith('pk_')).toBe(true);

    const detectionEngine = new DetectionEngine(repos);
    const graphService = new GraphService(repos);
    const realtimeHub = new RealtimeHub(jwtSecret);
    const coordinator = new ResponseCoordinator({
      repos,
      detectionEngine,
      graphService,
      realtimeHub,
    });
    queue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `watchtower-e2e-${runId}`,
      hooks: {
        onEventProcessed: async (event) => {
          await coordinator.handleProcessedEvent(event);
        },
      },
    });

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new RedisRateLimiter(redis),
      healthChecker: new LiveHealthChecker(pool, redis),
      encryptionKey,
      jwtSecret,
      graphService,
      realtimeHub,
      nodeEnv: 'development',
      onEventStored: async (event) => {
        await queue.enqueue({ projectId: event.project_id, eventId: event.id });
      },
    });

    apiUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    appClose = async () => {
      await app.close();
    };

    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    const dashboardRoot = path.resolve(currentDir, '..');
    viteServer = await createViteServer({
      root: dashboardRoot,
      configFile: path.join(dashboardRoot, 'vite.config.ts'),
      server: {
        port: 0,
        host: '127.0.0.1',
        proxy: {
          '/api': { target: apiUrl, changeOrigin: false },
          '/v1': { target: apiUrl, changeOrigin: false },
          '/ws': { target: apiUrl.replace(/^http/, 'ws'), ws: true, changeOrigin: false },
        },
      },
    });
    await viteServer.listen();
    const addr = viteServer.httpServer?.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to resolve Vite server port');
    }
    baseUrl = `http://127.0.0.1:${String(addr.port)}`;
  });

  test.afterAll(async () => {
    await viteServer.close();
    await appClose();
    await queue.close();
    await redis.quit();
    await pool.end();
  });

  test('login -> onboarding connected -> live attack node color -> investigation -> replay -> false positive persistence', async ({
    page,
  }) => {
    // 1. Login in Dashboard UI
    await page.goto(baseUrl);
    await page.getByLabel('Admin Email').fill(adminEmail);
    await page.getByLabel('Password').fill(adminPassword);
    await page.getByRole('button', { name: 'Sign In' }).click();

    await expect(page.getByTestId('nav-overview')).toBeVisible({ timeout: 10_000 });

    // 2. Onboarding tab starts waiting for first event
    await page.getByTestId('nav-onboarding').click();
    await expect(page.getByTestId('onboarding-connection-status')).toContainText(
      'Waiting for first event...',
    );

    // 3. Send first benign event at T0 (120 seconds ago) and verify status flips Connected live
    const nowMs = Date.now();
    const t0Iso = new Date(nowMs - 120_000).toISOString();
    const benignRes = await fetch(`${apiUrl}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${pkPlain}`,
        origin: 'http://localhost:5173',
      },
      body: JSON.stringify({
        events: [
          {
            event_id: crypto.randomUUID(),
            type: 'login_success',
            timestamp: t0Iso,
            external_uid: 'alice_benign',
            session_id: 'sess-alice-1',
            device_id: 'dev-alice-1',
            status: 'ok',
            source: 'sdk',
          },
        ],
      }),
    });
    expect(benignRes.status).toBe(200);
    const benignBody = (await benignRes.json()) as { accepted: number };
    expect(benignBody.accepted).toBe(1);

    await expect(page.getByTestId('onboarding-connection-status')).toContainText('Connected', {
      timeout: 10_000,
    });

    // 4. Open Graph Explorer before launching attack
    await page.getByTestId('nav-graph').click();
    await expect(page.getByTestId('cytoscape-canvas')).toBeVisible();

    // 5. Trigger brute_force against bob_victim (6 rapid failed logins) WITHOUT reloading page
    const attackEvents = Array.from({ length: 6 }, (_, i) => ({
      event_id: crypto.randomUUID(),
      type: 'login_failed',
      timestamp: new Date(nowMs - (6 - i) * 1_000).toISOString(),
      external_uid: 'bob_victim',
      session_id: 'sess-bob-attack',
      device_id: 'dev-bob-attack',
      status: 'failed',
      source: 'sdk',
    }));

    const attackRes = await fetch(`${apiUrl}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${pkPlain}`,
        origin: 'http://localhost:5173',
      },
      body: JSON.stringify({ events: attackEvents }),
    });
    expect(attackRes.status).toBe(200);
    const attackBody = (await attackRes.json()) as { accepted: number };
    expect(attackBody.accepted).toBe(6);

    // 6. Assert bob_victim appears live and turns amber (#f59e0b) or crimson (#dc2626) without page reload
    const bobNode = page.getByTestId('graph-node-bob_victim');
    await expect(bobNode).toHaveAttribute('data-color', /^#(f59e0b|dc2626)$/, { timeout: 8_000 });

    // 7. Click node to open Investigation Panel and check plain-English reasons
    await bobNode.click();
    await expect(page.getByTestId('investigation-panel')).toBeVisible({ timeout: 5_000 });
    await expect(page.getByTestId('investigation-panel')).toContainText('bob_victim');
    await expect(page.getByTestId('investigation-reasons')).not.toBeEmpty();
    await page.getByRole('button', { name: 'Close investigation panel' }).click();

    // 8. Move Replay slider back to T0 (min value), confirm banner and bob_victim disappearance
    const slider = page.getByTestId('replay-slider');
    const minAttr = await slider.getAttribute('min');
    expect(minAttr).toBeTruthy();
    await slider.fill(minAttr ?? '0');

    await expect(page.getByTestId('replay-banner')).toBeVisible({ timeout: 5_000 });
    await expect(page.getByTestId('graph-node-bob_victim')).toBeHidden({ timeout: 5_000 });

    await page.getByRole('button', { name: 'Return to Live' }).click();
    await expect(page.getByTestId('graph-node-bob_victim')).toBeVisible({ timeout: 5_000 });

    // 9. Alerts tab -> mark alert false_positive -> verify UI + DB persistence
    await page.getByTestId('nav-alerts').click();
    const fpBtn = page.getByRole('button', { name: 'False Positive' }).first();
    await expect(fpBtn).toBeVisible({ timeout: 5_000 });
    await fpBtn.click();

    await expect(page.locator('tbody')).toContainText('false_positive', { timeout: 5_000 });

    const dbAlerts = await pool.query<{ state: string }>(
      'SELECT state FROM alerts WHERE project_id = $1',
      [projectId],
    );
    expect(dbAlerts.rows.some((r) => r.state === 'false_positive')).toBe(true);

    // 10. Content Protection tab -> bot scraper alert + sharing breakdown + save device_limit
    const botRes = await fetch(`${apiUrl}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${pkPlain}`,
        origin: 'http://localhost:5173',
        'user-agent': 'yt-dlp/2026.10.01',
      },
      body: JSON.stringify({
        events: [
          {
            event_id: crypto.randomUUID(),
            type: 'segment_request',
            timestamp: new Date().toISOString(),
            external_uid: 'carol_scraper',
            session_id: 'sess-carol-bot',
            device_id: 'dev-carol-bot',
            resource: 'course42/video1',
            status: 'ok',
            meta: { segment_number: 1, segment_seconds: 10 },
            source: 'sdk',
          },
        ],
      }),
    });
    expect(botRes.status).toBe(200);

    await page.getByTestId('nav-content').click();
    await expect(page.getByTestId('scraping-alerts-list')).toContainText('yt-dlp', {
      timeout: 8_000,
    });

    await page.getByTestId('device-limit-input').fill('3');
    await page.getByTestId('save-device-limit-btn').click();
    await expect(page.getByTestId('device-limit-saved')).toContainText('3');

    // 11. Reports tab -> generate weekly report & verify summary, metrics, and PDF export
    await page.getByTestId('nav-reports').click();
    await page.getByTestId('generate-report-btn').click();
    await expect(page.getByTestId('report-summary-card')).toBeVisible({ timeout: 8_000 });
    await expect(page.getByTestId('export-pdf-link')).toBeVisible();
    const pdfHref = await page.getByTestId('export-pdf-link').getAttribute('href');
    expect(pdfHref).toContain('/pdf');
    const pdfResp = await page.request.get(`${baseUrl}${pdfHref ?? ''}`);
    expect(pdfResp.status()).toBe(200);
    const pdfText = (await pdfResp.body()).toString('utf8');
    expect(pdfText.startsWith('%PDF-1.4')).toBe(true);
  });
});
