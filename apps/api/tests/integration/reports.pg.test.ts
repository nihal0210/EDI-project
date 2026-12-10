import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { runSimulator } from '@watchtower/simulator';
import { TemplateSummaryProvider } from '@watchtower/summaries';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  generateAndStoreReport,
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
  type WeeklyReportMetrics,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(currentDir, '../../../../.env') });

describe('Phase 10 Integration: Report Metrics vs Independent SQL Queries (PostgreSQL)', () => {
  let pool: Pool;
  let redis: Redis;
  let queue: BullMqEventQueue;
  let appClose: () => Promise<void>;
  let apiUrl: string;
  let pkKey: string;
  let projectId: string;
  let repos: ReturnType<typeof createPgRepositories>;

  beforeAll(async () => {
    const databaseUrl =
      process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
    const encKey = parseEncryptionKey(
      process.env['APP_ENCRYPTION_KEY'] ??
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );

    pool = new Pool({ connectionString: databaseUrl });
    redis = new Redis(redisUrl);
    repos = createPgRepositories(pool);

    const project = await repos.projects.createProject({
      name: `Phase10 Reports ${crypto.randomUUID().slice(0, 8)}`,
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });
    projectId = project.id;

    const pkPair = generateApiKey('pk');
    pkKey = pkPair.rawKey;
    await repos.projects.createApiKey({
      project_id: projectId,
      kind: 'pk',
      key_hash: pkPair.keyHash,
      prefix: pkPair.prefix,
      allowed_origins: [],
    });

    const detectionEngine = new DetectionEngine(repos);
    const graphService = new GraphService(repos);
    const coordinator = new ResponseCoordinator({
      repos,
      detectionEngine,
      graphService,
    });

    queue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `phase10-int-${crypto.randomUUID().slice(0, 8)}`,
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
    apiUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    appClose = () => app.close();
  });

  afterAll(async () => {
    await appClose();
    await queue.close();
    await redis.quit();
    await pool.end();
  });

  it('computes report metrics matching independent PostgreSQL SQL queries on normal_day dataset', async () => {
    const nowMs = Date.now();
    const baseMs = nowMs - 120_000;

    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'normal_day',
      seed: 42,
      speed: 100,
      baseTimeMs: baseMs,
    });
    await new Promise((r) => setTimeout(r, 1200));

    const periodStart = new Date(nowMs - 7 * 86_400_000);
    const periodEnd = new Date(nowMs + 60_000);

    const storedReport = await generateAndStoreReport({
      repos,
      projectId,
      periodStart,
      periodEnd,
      summaryProvider: new TemplateSummaryProvider(),
    });
    const metrics = storedReport.metrics as unknown as WeeklyReportMetrics;

    // Independent SQL checks
    const activeUsersSql = await pool.query<{ cnt: string }>(
      `SELECT COUNT(DISTINCT user_id)::text AS cnt FROM events WHERE project_id = $1 AND ts >= $2 AND ts <= $3`,
      [projectId, periodStart.toISOString(), periodEnd.toISOString()],
    );
    expect(metrics.active_users).toBe(Number.parseInt(activeUsersSql.rows[0]?.cnt ?? '0', 10));

    const newUsersSql = await pool.query<{ cnt: string }>(
      `SELECT COUNT(*)::text AS cnt FROM monitored_users WHERE project_id = $1 AND first_seen >= $2 AND first_seen <= $3`,
      [projectId, periodStart.toISOString(), periodEnd.toISOString()],
    );
    expect(metrics.new_users).toBe(Number.parseInt(newUsersSql.rows[0]?.cnt ?? '0', 10));

    const loginsSql = await pool.query<{ type: string; cnt: string }>(
      `SELECT type, COUNT(*)::text AS cnt FROM events WHERE project_id = $1 AND ts >= $2 AND ts <= $3 AND type IN ('login_success', 'login_failed') GROUP BY type`,
      [projectId, periodStart.toISOString(), periodEnd.toISOString()],
    );
    const loginSqlMap = new Map(loginsSql.rows.map((r) => [r.type, Number.parseInt(r.cnt, 10)]));
    expect(metrics.login_success_count).toBe(loginSqlMap.get('login_success') ?? 0);
    expect(metrics.login_failed_count).toBe(loginSqlMap.get('login_failed') ?? 0);

    const countrySql = await pool.query<{ country: string; cnt: string }>(
      `SELECT COALESCE(ip.country, 'UNKNOWN') AS country, COUNT(*)::text AS cnt
       FROM events ev
       JOIN ip_entities ip ON ev.ip_id = ip.id
       WHERE ev.project_id = $1 AND ev.ts >= $2 AND ev.ts <= $3
       GROUP BY 1 ORDER BY COUNT(*) DESC, 1 ASC`,
      [projectId, periodStart.toISOString(), periodEnd.toISOString()],
    );
    expect(metrics.top_countries[0]?.country).toBe(countrySql.rows[0]?.country);
    expect(metrics.top_countries[0]?.count).toBe(
      Number.parseInt(countrySql.rows[0]?.cnt ?? '0', 10),
    );

    const resourceSql = await pool.query<{ name: string; cnt: string }>(
      `SELECT r.name, COUNT(*)::text AS cnt
       FROM events ev
       JOIN resources r ON ev.resource_id = r.id
       WHERE ev.project_id = $1 AND ev.ts >= $2 AND ev.ts <= $3
       GROUP BY r.name ORDER BY COUNT(*) DESC, r.name ASC`,
      [projectId, periodStart.toISOString(), periodEnd.toISOString()],
    );
    expect(metrics.content_most_accessed.length).toBe(resourceSql.rows.length);
  });
});
