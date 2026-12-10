import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { runSimulator } from '@watchtower/simulator';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
  generateApiKey,
  generateProjectHmacSecret,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(currentDir, '../../../../.env') });

describe('Phase 9 Integration: Baselines & Graph Analytics (PostgreSQL + Redis + BullMQ)', () => {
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
      name: `Phase9 Integration ${crypto.randomUUID().slice(0, 8)}`,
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
      queueName: `phase9-int-${crypto.randomUUID().slice(0, 8)}`,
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

  async function waitForSignalType(signalType: string, externalUid?: string): Promise<void> {
    const deadline = Date.now() + 8_000;
    while (Date.now() < deadline) {
      let userId: string | undefined;
      if (externalUid) {
        const user = await repos.entities.getMonitoredUserByExternalUid(projectId, externalUid);
        userId = user?.id;
      }
      const signals = await repos.detection.listSignals(projectId, userId);
      if (signals.some((s) => s.signal_type === signalType)) return;
      await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error(`Timed out waiting for signal ${signalType}`);
  }

  it('triggers impossible_travel, new_country, and credential_stuffing while keeping normal_day & benign_travel clean', async () => {
    const baseMs = Date.now() - 120_000;

    // Benign traffic + benign_travel first -> record baseline & verify 0 false alerts
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'normal_day',
      seed: 301,
      speed: 100,
      baseTimeMs: baseMs,
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'benign_travel',
      seed: 302,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'benign-pune-mumbai',
    });

    // Wait briefly for queue processing of benign scenarios
    await new Promise((r) => setTimeout(r, 1200));
    const alertsAfterNormal = await repos.detection.listAlerts(projectId);
    expect(alertsAfterNormal).toHaveLength(0);

    // Attack scenarios
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'impossible_travel',
      seed: 303,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-imp-travel',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'new_country',
      seed: 304,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-new-country',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'credential_stuffing',
      seed: 305,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-stuffed',
    });

    await waitForSignalType('impossible_travel', 'u-imp-travel');
    await waitForSignalType('new_country', 'u-new-country');
    await waitForSignalType('credential_stuffing');

    const impUser = await repos.entities.getMonitoredUserByExternalUid(projectId, 'u-imp-travel');
    expect(impUser?.current_status).toBe('CRITICAL');
    expect(impUser?.current_risk).toBeGreaterThanOrEqual(80);
  });
});
