import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import net from 'node:net';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  encryptSecret,
  FixtureResolver,
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  HttpMlScorerClient,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(currentDir, '../../../../.env') });

async function findFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('Failed to get free port'));
        return;
      }
      const { port } = addr;
      srv.close(() => {
        resolve(port);
      });
    });
  });
}

describe('Phase 11 Integration: ML Service Stop / Graceful Degradation / Resume (PostgreSQL + Redis + FastAPI)', () => {
  let pool: Pool;
  let redis: Redis;
  let queue: BullMqEventQueue;
  let appClose: () => Promise<void>;
  let apiUrl: string;
  let mlUrl: string;
  let mlPort: number;
  let pkKey: string;
  let projectId: string;
  let repos: ReturnType<typeof createPgRepositories>;
  let modelDir: string;

  beforeAll(async () => {
    const databaseUrl =
      process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
    const encKey = parseEncryptionKey(
      process.env['APP_ENCRYPTION_KEY'] ??
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );

    mlPort = await findFreePort();
    mlUrl = `http://127.0.0.1:${String(mlPort)}`;
    modelDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wt-ml-pg-'));

    pool = new Pool({ connectionString: databaseUrl });
    redis = new Redis(redisUrl);
    repos = createPgRepositories(pool);

    const project = await repos.projects.createProject({
      name: `Phase11 ML Integration ${crypto.randomUUID().slice(0, 8)}`,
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

    const mlClient = new HttpMlScorerClient(mlUrl, { timeoutMs: 1200 });
    const detectionEngine = new DetectionEngine(repos, undefined, mlClient);
    const graphService = new GraphService(repos);
    const coordinator = new ResponseCoordinator({
      repos,
      detectionEngine,
      graphService,
    });

    queue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `phase11-int-${crypto.randomUUID().slice(0, 8)}`,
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
      healthChecker: new LiveHealthChecker(pool, redis, mlUrl),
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
    fs.rmSync(modelDir, { recursive: true, force: true });
  });

  it('keeps processing when ML service is stopped and records unavailability, then resumes ML signals when started', async () => {
    const mlDir = path.resolve(currentDir, '../../../../services/ml');

    // 1. ML server is STOPPED -> send event -> platform succeeds & snapshot records ml_status=unavailable
    const resOffline = await fetch(`${apiUrl}/v1/events`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${pkKey}`,
      },
      body: JSON.stringify({
        events: [
          {
            event_id: crypto.randomUUID(),
            type: 'login_success',
            timestamp: new Date(Date.now() - 10_000).toISOString(),
            external_uid: 'ml-resilient-user',
            session_id: 'sess-ml-pg-1',
            device_id: 'dev-ml-pg-1',
            status: 'ok',
            source: 'sdk',
          },
        ],
      }),
    });
    expect(resOffline.status).toBe(200);

    const user = await repos.entities.getMonitoredUserByExternalUid(projectId, 'ml-resilient-user');
    expect(user).toBeTruthy();

    let recordedUnavailable = false;
    const deadlineOffline = Date.now() + 8_000;
    while (Date.now() < deadlineOffline) {
      if (user) {
        const snaps = await repos.detection.listRiskSnapshots(projectId, user.id);
        if (snaps[0]?.reasons.some((r) => r.evidence?.['ml_status'] === 'unavailable')) {
          recordedUnavailable = true;
          break;
        }
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    expect(recordedUnavailable).toBe(true);

    // 2. Start real FastAPI ML service, train on normal sessions, then send an anomalous attack session
    const mlProc = spawn('python', ['app.py'], {
      cwd: mlDir,
      env: { ...process.env, PORT: String(mlPort), MODEL_DIR: modelDir },
      stdio: 'ignore',
    });

    try {
      const deadlineUp = Date.now() + 10_000;
      let up = false;
      while (Date.now() < deadlineUp) {
        try {
          const h = await fetch(`${mlUrl}/health`);
          if (h.ok) {
            up = true;
            break;
          }
        } catch {
          // still starting
        }
        await new Promise((r) => setTimeout(r, 200));
      }
      expect(up).toBe(true);

      // Verify /v1/health reports ml_service: ok now
      const apiHealth = await fetch(`${apiUrl}/v1/health`);
      expect(((await apiHealth.json()) as { ml_service: string }).ml_service).toBe('ok');

      // Train model for this project
      const baseTrainMs = Date.now() - 86_400_000;
      const normalSessions = Array.from({ length: 20 }, (_, i) => [
        {
          type: 'login_success',
          timestamp: new Date(baseTrainMs + i * 3600_000).toISOString(),
          ip_hash: 'home-ip',
          status: 'ok',
        },
        {
          type: 'content_play',
          timestamp: new Date(baseTrainMs + i * 3600_000 + 25_000).toISOString(),
          resource: `course1/vid${String((i % 3) + 1)}`,
          ip_hash: 'home-ip',
          status: 'ok',
          meta: { bytes: 80_000 + i * 2_000 },
        },
      ]);
      const trainResp = await fetch(`${mlUrl}/train`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ project_id: projectId, sessions: normalSessions }),
      });
      expect(trainResp.status).toBe(200);

      // Send extreme anomalous session into Watchtower -> triggers ml_anomaly / sequence_surprise
      const attackTs = Date.now();
      const resOnline = await fetch(`${apiUrl}/v1/events`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${pkKey}`,
        },
        body: JSON.stringify({
          events: [
            {
              event_id: crypto.randomUUID(),
              type: 'login_failed',
              timestamp: new Date(attackTs - 4_000).toISOString(),
              external_uid: 'ml-resilient-user',
              session_id: 'sess-ml-pg-attack',
              device_id: 'dev-ml-pg-2',
              status: 'failed',
              source: 'sdk',
            },
            {
              event_id: crypto.randomUUID(),
              type: 'segment_request',
              timestamp: new Date(attackTs - 1_000).toISOString(),
              external_uid: 'ml-resilient-user',
              session_id: 'sess-ml-pg-attack',
              device_id: 'dev-ml-pg-2',
              resource: 'config/secrets',
              status: 'ok',
              meta: { bytes: 300_000_000 },
              source: 'rest',
            },
          ],
        }),
      });
      expect(resOnline.status).toBe(200);

      let resumedMlSignal = false;
      const deadlineMlSig = Date.now() + 8_000;
      while (Date.now() < deadlineMlSig) {
        if (user) {
          const sigs = await repos.detection.listSignals(projectId, user.id);
          if (
            sigs.some(
              (s) => s.signal_type === 'ml_anomaly' || s.signal_type === 'sequence_surprise',
            )
          ) {
            resumedMlSignal = true;
            break;
          }
        }
        await new Promise((r) => setTimeout(r, 150));
      }
      expect(resumedMlSignal).toBe(true);
    } finally {
      mlProc.kill();
    }
  }, 30_000);
});
