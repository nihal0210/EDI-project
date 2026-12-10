import crypto from 'node:crypto';
import fs from 'node:fs';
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
  encryptSecret,
  FixtureResolver,
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

describe('Phase 4: BullMQ processing pipeline & Temporal Graph (PostgreSQL + Redis)', () => {
  it('processes ingested events asynchronously via BullMQ into graph_edges and supports point-in-time replay', async () => {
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
      name: `phase4-bullmq-${Date.now().toString()}`,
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

    const eventQueue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `wt-test-events-${Date.now().toString()}`,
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

    const t1 = new Date(Date.now() - 120_000).toISOString();
    const tMid = new Date(Date.now() - 90_000);
    const t2 = new Date(Date.now() - 60_000).toISOString();

    try {
      const res = await app.inject({
        method: 'POST',
        url: '/v1/events',
        headers: {
          authorization: `Bearer ${keyPair.rawKey}`,
          'x-debug-ip': '203.0.113.10',
          'user-agent': 'Mozilla/5.0 Chrome/131.0.0.0',
        },
        payload: {
          events: [
            {
              event_id: crypto.randomUUID(),
              type: 'login_success',
              timestamp: t1,
              external_uid: 'alice',
              session_id: 'sess-bull-1',
              device_id: 'dev-bull-1',
              status: 'ok',
              source: 'sdk',
            },
            {
              event_id: crypto.randomUUID(),
              type: 'resource_access',
              timestamp: t2,
              external_uid: 'alice',
              session_id: 'sess-bull-1',
              device_id: 'dev-bull-1',
              resource: 'finance/report',
              status: 'ok',
              source: 'sdk',
            },
          ],
        },
      });
      expect(res.statusCode).toBe(200);

      await eventQueue.waitForIdle(5000);

      const graphService = new GraphService(repos);
      const midSnap = await graphService.getGraphAt(project.id, tMid);
      expect(midSnap.nodes.some((n) => n.type === 'RESOURCE')).toBe(false);
      expect(midSnap.nodes.some((n) => n.type === 'USER' && n.label === 'alice')).toBe(true);

      const fullSnap = await graphService.getGraphAt(project.id, new Date(t2));
      expect(
        fullSnap.nodes.some((n) => n.type === 'RESOURCE' && n.label === 'finance/report'),
      ).toBe(true);
      expect(fullSnap.edges.some((e) => e.relation === 'ACCESSED')).toBe(true);
    } finally {
      await eventQueue.close();
      await app.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
      await redis.quit();
      await pool.end();
    }
  }, 20_000);
});
