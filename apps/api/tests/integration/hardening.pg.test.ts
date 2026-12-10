import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  encryptSecret,
  ensureDefaultAdminUser,
  FixtureResolver,
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
  runPrivacyRetentionJob,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(currentDir, '../../../../.env') });

describe('Phase 14 Integration: PostgreSQL retention, Redis outage 503, and 15-minute fresh onboarding flow', () => {
  it('enforces PostgreSQL raw IP & event retention with fake clock and returns 503 on Redis outage', async () => {
    const databaseUrl =
      process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
    const encKey = parseEncryptionKey(
      process.env['APP_ENCRYPTION_KEY'] ??
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );

    const pool = new Pool({ connectionString: databaseUrl });
    const redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);

    const t0 = new Date('2026-10-01T10:00:00.000Z');
    const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
    settings.privacy.store_raw_ip = true;
    settings.privacy.raw_ip_retention_days = 30;
    settings.privacy.event_retention_days = 90;

    const project = await repos.projects.createProject({
      name: `Phase14 Hardening PG ${crypto.randomUUID().slice(0, 8)}`,
      settings,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });
    const pk = generateApiKey('pk');
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: pk.keyHash,
      prefix: pk.prefix,
      allowed_origins: [],
    });

    // Separate disposable Redis client for outage simulation
    const outageRedis = new Redis(redisUrl, { maxRetriesPerRequest: 0, enableOfflineQueue: false });
    await new Promise<void>((resolve, reject) => {
      outageRedis.once('ready', () => {
        resolve();
      });
      outageRedis.once('error', (err) => {
        reject(err);
      });
    });
    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new RedisRateLimiter(outageRedis),
      healthChecker: new LiveHealthChecker(pool, outageRedis),
      encryptionKey: encKey,
      nodeEnv: 'development',
      nowFn: () => t0,
    });

    try {
      const okRes = await app.inject({
        method: 'POST',
        url: '/v1/events',
        headers: {
          authorization: `Bearer ${pk.rawKey}`,
          'x-debug-ip': '203.0.113.10',
        },
        payload: {
          events: [
            {
              event_id: crypto.randomUUID(),
              type: 'login_success',
              timestamp: t0.toISOString(),
              external_uid: 'pg-ret-alice',
              session_id: 'sess-pg-ret-1',
              device_id: 'dev-pg-ret-1',
              status: 'ok',
              source: 'sdk',
            },
          ],
        },
      });
      expect(okRes.statusCode).toBe(200);

      // Verify raw IP purged at day 31 and event deleted at day 91 in PostgreSQL
      const day31 = new Date(t0.getTime() + 31 * 86_400_000);
      await runPrivacyRetentionJob(repos, day31);
      expect((await repos.events.listEvents(project.id))[0]?.raw_ip).toBeNull();
      expect((await repos.entities.listIpEntities(project.id))[0]?.raw_ip).toBeNull();

      const day91 = new Date(t0.getTime() + 91 * 86_400_000);
      await runPrivacyRetentionJob(repos, day91);
      expect(await repos.events.listEvents(project.id)).toHaveLength(0);

      // Simulate Redis outage -> health returns 503 and ingestion returns 503
      outageRedis.disconnect();
      const healthDown = await app.inject({ method: 'GET', url: '/v1/health' });
      expect(healthDown.statusCode).toBe(503);

      const ingestDown = await app.inject({
        method: 'POST',
        url: '/v1/events',
        headers: {
          authorization: `Bearer ${pk.rawKey}`,
          'x-debug-ip': '203.0.113.10',
        },
        payload: {
          events: [
            {
              event_id: crypto.randomUUID(),
              type: 'login_success',
              timestamp: new Date().toISOString(),
              external_uid: 'pg-outage-alice',
              session_id: 'sess-outage-1',
              device_id: 'dev-outage-1',
              status: 'ok',
              source: 'sdk',
            },
          ],
        },
      });
      expect(ingestDown.statusCode).toBe(503);
    } finally {
      await app.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
      await redis.quit();
      await pool.end();
    }
  });

  it('completes fresh-project onboarding from setup to live alert and decision API in seconds', async () => {
    const startMs = Date.now();
    const databaseUrl =
      process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
    const encKey = parseEncryptionKey(
      process.env['APP_ENCRYPTION_KEY'] ??
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );

    const pool = new Pool({ connectionString: databaseUrl });
    const redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);

    const runId = crypto.randomUUID().slice(0, 8);
    const seeded = await ensureDefaultAdminUser({
      repos,
      encryptionKey: encKey,
      email: `onboard-${runId}@watchtower.test`,
      password: `OnboardPass!${runId}`,
      projectName: `New Dev App ${runId}`,
    });

    const detectionEngine = new DetectionEngine(repos);
    const graphService = new GraphService(repos);
    const coordinator = new ResponseCoordinator({ repos, detectionEngine, graphService });
    const queue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `wt-onboard-${runId}`,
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
      encryptionKey: encKey,
      graphService,
      nodeEnv: 'development',
      onEventStored: async (ev) => {
        await queue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });

    try {
      const apiUrl = await app.listen({ port: 0, host: '127.0.0.1' });
      const now = Date.now();
      const events = [
        {
          event_id: crypto.randomUUID(),
          type: 'login_failed',
          timestamp: new Date(now - 20_000).toISOString(),
          external_uid: 'newdev-alice',
          session_id: 'sess-nd-1',
          device_id: 'dev-nd-1',
          status: 'failed',
          error_code: 'auth/wrong-password',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'login_success',
          timestamp: new Date(now - 10_000).toISOString(),
          external_uid: 'newdev-alice',
          session_id: 'sess-nd-2',
          device_id: 'dev-nd-1',
          status: 'ok',
          source: 'sdk',
        },
        {
          event_id: crypto.randomUUID(),
          type: 'resource_access',
          timestamp: new Date(now).toISOString(),
          external_uid: 'newdev-alice',
          session_id: 'sess-nd-2',
          device_id: 'dev-nd-1',
          resource: 'config/settings',
          status: 'ok',
          source: 'sdk',
        },
      ];

      const ingestRes = await fetch(`${apiUrl}/v1/events`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${seeded.pkPlain ?? ''}`,
          origin: 'http://localhost:5173',
          'x-debug-ip': '192.0.2.10',
        },
        body: JSON.stringify({ events }),
      });
      expect(ingestRes.status).toBe(200);
      await queue.waitForIdle(8_000);

      const riskRes = await fetch(`${apiUrl}/v1/users/newdev-alice/risk`, {
        headers: { authorization: `Bearer ${seeded.skPlain ?? ''}` },
      });
      expect(riskRes.status).toBe(200);
      const riskBody = (await riskRes.json()) as { score: number; status: string };
      expect(riskBody.status).toBe('CRITICAL');
      expect(riskBody.score).toBe(85);
      const elapsedMs = Date.now() - startMs;
      expect(elapsedMs).toBeLessThan(15_000);
    } finally {
      await app.close();
      await queue.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [seeded.project.id]);
      await redis.quit();
      await pool.end();
    }
  });
});
