import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { buildApp } from '../../src/app.js';
import {
  encryptSecret,
  generateApiKey,
  generateProjectHmacSecret,
  parseEncryptionKey,
} from '../../src/crypto/secrets.js';
import { createPgRepositories } from '../../src/db/index.js';
import { FixtureResolver } from '../../src/enrichment/geo.js';
import { LiveHealthChecker } from '../../src/health.js';
import { RedisRateLimiter } from '../../src/ingestion/rateLimit.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

describe('Phase 2: Ingestion integration (Fastify + PostgreSQL + Redis)', () => {
  it('ingests events over real HTTP into PostgreSQL and validates live health', async () => {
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
      name: `ingestion-int-${Date.now().toString()}`,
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

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new RedisRateLimiter(redis),
      healthChecker: new LiveHealthChecker(pool, redis, process.env['ML_SERVICE_URL']),
      encryptionKey: encKey,
      nodeEnv: 'development',
    });

    const address = await app.listen({ port: 0, host: '127.0.0.1' });

    try {
      const healthRes = await fetch(`${address}/v1/health`);
      expect(healthRes.status).toBe(200);
      const healthJson = (await healthRes.json()) as {
        status: string;
        database: string;
        redis: string;
      };
      expect(healthJson.status).toBe('ok');
      expect(healthJson.database).toBe('ok');
      expect(healthJson.redis).toBe('ok');

      const eventId = crypto.randomUUID();
      const postRes = await fetch(`${address}/v1/events`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${keyPair.rawKey}`,
          'x-debug-ip': '203.0.113.10',
          'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
        },
        body: JSON.stringify({
          events: [
            {
              event_id: eventId,
              type: 'login_success',
              timestamp: new Date().toISOString(),
              external_uid: 'alice',
              session_id: 'sess-int-1',
              device_id: 'dev-int-1',
              status: 'ok',
              source: 'sdk',
            },
          ],
        }),
      });
      expect(postRes.status).toBe(200);
      expect(await postRes.json()).toEqual({ accepted: 1, duplicates: 0, rejected: [] });

      const stored = await repos.events.getEventByEventId(project.id, eventId);
      expect(stored).not.toBeNull();
      expect(stored?.raw_ip).toBeNull();

      const ips = await repos.entities.listIpEntities(project.id);
      expect(ips[0]?.city).toBe('Pune');
      expect(ips[0]?.asn).toBe(9829);
    } finally {
      await app.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
      await redis.quit();
      await pool.end();
    }
  });
});
