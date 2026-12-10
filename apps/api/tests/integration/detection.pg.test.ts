import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { runSimulator } from '@watchtower/simulator';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  generateApiKey,
  generateProjectHmacSecret,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

describe('Phase 5: Simulator -> Ingestion -> BullMQ -> Detection -> PostgreSQL', () => {
  it('alerts on brute_force and compromise_chain with reasons, while normal_day has no CRITICAL alert', async () => {
    const databaseUrl = process.env['DATABASE_URL'];
    const redisUrl = process.env['REDIS_URL'];
    const encHex = process.env['APP_ENCRYPTION_KEY'];
    if (!databaseUrl || !redisUrl || !encHex) {
      throw new Error('DATABASE_URL, REDIS_URL, and APP_ENCRYPTION_KEY are required');
    }

    const pool = new Pool({ connectionString: databaseUrl });
    const redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);
    const encKey = parseEncryptionKey(encHex);

    const project = await repos.projects.createProject({
      name: `phase5-det-${Date.now().toString()}`,
      settings: DEFAULT_PROJECT_SETTINGS,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });
    const keyPair = generateApiKey('pk');
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: keyPair.keyHash,
      prefix: keyPair.prefix,
    });

    const engine = new DetectionEngine(repos);
    const eventQueue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `wt-phase5-det-${Date.now().toString()}`,
      hooks: {
        onEventProcessed: async (event) => {
          await engine.processEvent(event);
        },
      },
    });

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new RedisRateLimiter(redis),
      healthChecker: new LiveHealthChecker(pool, redis),
      encryptionKey: encKey,
      nodeEnv: 'development',
      onEventStored: async (ev) => {
        await eventQueue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });

    try {
      const baseTimeMs = Date.now() - 120_000;

      // 1. Run normal_day -> must produce zero CRITICAL alerts
      await runSimulator({
        apiUrl: address,
        apiKey: keyPair.rawKey,
        scenario: 'normal_day',
        seed: 11,
        speed: 100,
        baseTimeMs,
      });
      await eventQueue.waitForIdle(5000);
      const normalAlerts = await repos.detection.listAlerts(project.id);
      expect(normalAlerts.filter((a) => a.severity === 'critical')).toHaveLength(0);

      // 2. Run brute_force -> R1 alert with reasons
      await runSimulator({
        apiUrl: address,
        apiKey: keyPair.rawKey,
        scenario: 'brute_force',
        seed: 12,
        speed: 100,
        baseTimeMs,
        targetUser: 'bf-victim',
      });
      await eventQueue.waitForIdle(5000);
      const bfUser = await repos.entities.getMonitoredUserByExternalUid(project.id, 'bf-victim');
      expect(bfUser?.current_risk).toBe(60);
      expect(bfUser?.current_status).toBe('SUSPICIOUS');
      const bfAlerts = await repos.detection.listAlerts(project.id, { user_id: bfUser?.id });
      expect(bfAlerts.some((a) => a.rule_or_detector === 'rule_r1')).toBe(true);
      expect(bfAlerts[0]?.reasons[0]?.signal).toBe('repeated_failed_logins');

      // 3. Run compromise_chain -> R4 CRITICAL alert (score 85) with reasons
      await runSimulator({
        apiUrl: address,
        apiKey: keyPair.rawKey,
        scenario: 'compromise_chain',
        seed: 13,
        speed: 100,
        baseTimeMs,
        targetUser: 'cc-victim',
      });
      await eventQueue.waitForIdle(5000);
      const ccUser = await repos.entities.getMonitoredUserByExternalUid(project.id, 'cc-victim');
      expect(ccUser?.current_risk).toBe(85);
      expect(ccUser?.current_status).toBe('CRITICAL');
      const ccAlerts = await repos.detection.listAlerts(project.id, { user_id: ccUser?.id });
      expect(
        ccAlerts.some((a) => a.rule_or_detector === 'rule_r4' && a.severity === 'critical'),
      ).toBe(true);
      expect(ccAlerts[0]?.reasons[0]?.signal).toBe('compromise_chain');
    } finally {
      await eventQueue.close();
      await app.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
      await redis.quit();
      await pool.end();
    }
  }, 30_000);
});
