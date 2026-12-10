import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { DEFAULT_PROJECT_SETTINGS, EVENT_TYPES } from '@watchtower/shared';
import { buildApp } from './app.js';
import {
  encryptSecret,
  generateApiKey,
  generateProjectHmacSecret,
  parseEncryptionKey,
} from './crypto/secrets.js';
import { createPgRepositories } from './db/index.js';
import { FixtureResolver } from './enrichment/geo.js';
import { LiveHealthChecker } from './health.js';
import { RedisRateLimiter } from './ingestion/rateLimit.js';

async function main(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../../.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }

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
    name: `phase2-sandbox-${Date.now().toString()}`,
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
    const debugIps = ['203.0.113.10', '203.0.113.20', '198.51.100.10', '192.0.2.10'];
    const baseMs = Date.now() - 60_000;
    const events = Array.from({ length: 50 }, (_, i) => {
      const type = EVENT_TYPES[i % EVENT_TYPES.length] ?? 'login_success';
      return {
        event_id: crypto.randomUUID(),
        type,
        timestamp: new Date(baseMs + i * 1000).toISOString(),
        external_uid: `user-${String((i % 5) + 1)}`,
        session_id: `sess-${String((i % 5) + 1)}`,
        device_id: `dev-${String((i % 3) + 1)}`,
        resource: [
          'content_play',
          'heartbeat',
          'content_stop',
          'resource_access',
          'segment_request',
        ].includes(type)
          ? 'course42/video1'
          : undefined,
        status: type === 'login_failed' ? 'failed' : 'ok',
        source: 'sdk',
      };
    });

    const res = await fetch(`${address}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${keyPair.rawKey}`,
        'x-debug-ip': debugIps[0] ?? '203.0.113.10',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
      },
      body: JSON.stringify({ events }),
    });
    const postResult = (await res.json()) as unknown;

    const storedRows = await repos.events.listEvents(project.id, { limit: 5 });
    const countsByType = await repos.events.countEventsByType(project.id);
    const ips = await repos.entities.listIpEntities(project.id);

    console.log(
      JSON.stringify(
        {
          endpoint: `${address}/v1/events`,
          responseStatus: res.status,
          postResult,
          countsByType,
          sampleStoredEvent: storedRows[0],
          enrichedIpEntity: ips[0],
        },
        null,
        2,
      ),
    );
  } finally {
    await app.close();
    await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
    await redis.quit();
    await pool.end();
  }
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
