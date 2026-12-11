import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { buildApp } from './app.js';
import { ensureDefaultAdminUser } from './admin/seed.js';
import { parseEncryptionKey } from './crypto/secrets.js';
import { createPgRepositories } from './db/index.js';
import { DetectionEngine } from './detection/engine.js';
import { createGeoResolver } from './enrichment/geo.js';
import { GraphService } from './graph/service.js';
import { LiveHealthChecker } from './health.js';
import { RedisRateLimiter } from './ingestion/rateLimit.js';
import { HttpMlScorerClient } from './ml/client.js';
import { BullMqEventQueue } from './pipeline/queue.js';
import { runPrivacyRetentionJob } from './privacy/retention.js';
import { ResponseCoordinator } from './response/coordinator.js';
import { WebhookDispatcher } from './response/webhooks.js';
import { RealtimeHub } from './response/websocket.js';

function loadRootEnv(): void {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const envPath = path.resolve(currentDir, '../../../.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }
}

export async function startServerFromEnv(): Promise<{
  close: () => Promise<void>;
  address: string;
}> {
  loadRootEnv();
  const databaseUrl = process.env['DATABASE_URL'];
  const redisUrl = process.env['REDIS_URL'];
  const encKeyHex = process.env['APP_ENCRYPTION_KEY'];
  if (!databaseUrl || !redisUrl || !encKeyHex) {
    throw new Error('DATABASE_URL, REDIS_URL, and APP_ENCRYPTION_KEY are required');
  }

  const pool = new Pool({ connectionString: databaseUrl });
  pool.on('error', (err) => {
    console.error('[watchtower] pg pool idle client error:', err.message);
  });
  const redis = new Redis(redisUrl);
  const repos = createPgRepositories(pool);
  const geoResolver = await createGeoResolver(
    process.env['GEO_PROVIDER'],
    process.env['MAXMIND_DB_PATH'],
  );
  const encryptionKey = parseEncryptionKey(encKeyHex);
  const jwtSecret = process.env['SESSION_JWT_SECRET'] ?? 'watchtower-dev-jwt-secret';
  const rateLimiter = new RedisRateLimiter(redis);
  const mlUrl = process.env['ML_SERVICE_URL'];
  const mlClient = mlUrl && mlUrl.trim().length > 0 ? new HttpMlScorerClient(mlUrl) : undefined;
  const detectionEngine = new DetectionEngine(repos, undefined, mlClient);
  const graphService = new GraphService(repos);
  const realtimeHub = new RealtimeHub(jwtSecret);
  const webhookDispatcher = new WebhookDispatcher({ repos, encryptionKey });
  const coordinator = new ResponseCoordinator({
    repos,
    detectionEngine,
    graphService,
    realtimeHub,
    webhookDispatcher,
  });
  const eventQueue = new BullMqEventQueue({
    redisUrl,
    repos,
    hooks: {
      onEventProcessed: async (event) => {
        await coordinator.handleProcessedEvent(event);
      },
    },
  });
  const decayTimer = setInterval(() => {
    void detectionEngine.runDecayTick(new Date()).catch((err: unknown) => {
      console.error(
        '[watchtower] decay tick failed:',
        err instanceof Error ? err.message : String(err),
      );
    });
  }, 60_000);
  decayTimer.unref();
  const retentionTimer = setInterval(
    () => {
      void runPrivacyRetentionJob(repos, new Date()).catch((err: unknown) => {
        console.error(
          '[watchtower] retention job failed:',
          err instanceof Error ? err.message : String(err),
        );
      });
    },
    24 * 60 * 60 * 1000,
  );
  retentionTimer.unref();
  const healthChecker = new LiveHealthChecker(pool, redis, process.env['ML_SERVICE_URL']);
  const nodeEnv = process.env['NODE_ENV'] ?? 'development';
  const port = Number.parseInt(process.env['PORT'] ?? '3000', 10);

  if (process.env['SEED_DEFAULT_ADMIN'] !== 'false') {
    await ensureDefaultAdminUser({
      repos,
      encryptionKey,
      email: process.env['ADMIN_EMAIL'],
      password: process.env['ADMIN_PASSWORD'],
    });
  }

  const app = buildApp({
    repos,
    geoResolver,
    rateLimiter,
    healthChecker,
    encryptionKey,
    nodeEnv,
    jwtSecret,
    graphService,
    webhookDispatcher,
    realtimeHub,
    logger: true,
    onEventStored: async (event) => {
      await eventQueue.enqueue({ projectId: event.project_id, eventId: event.id });
    },
  });

  const address = await app.listen({ port, host: '0.0.0.0' });
  return {
    address,
    close: async () => {
      clearInterval(decayTimer);
      clearInterval(retentionTimer);
      await app.close();
      await eventQueue.close();
      await redis.quit();
      await pool.end();
    },
  };
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  startServerFromEnv().catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  });
}
