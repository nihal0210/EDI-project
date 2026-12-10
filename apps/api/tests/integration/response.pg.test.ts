import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import Fastify from 'fastify';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import WebSocket from 'ws';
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
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RealtimeHub,
  RedisRateLimiter,
  ResponseCoordinator,
  SESSION_COOKIE_NAME,
  signAdminSessionJwt,
  verifyWebhookSignature,
  WebhookDispatcher,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

describe('Phase 6: E2E Compromise Chain -> Signed Webhook + Decision API + WebSocket', () => {
  it('delivers signed webhook, WebSocket risk/alert updates, and CRITICAL Decision API answer consistently', async () => {
    const databaseUrl = process.env['DATABASE_URL'];
    const redisUrl = process.env['REDIS_URL'];
    const encHex = process.env['APP_ENCRYPTION_KEY'];
    const jwtSecret = process.env['SESSION_JWT_SECRET'] ?? 'phase6-int-jwt-secret';
    if (!databaseUrl || !redisUrl || !encHex) {
      throw new Error('DATABASE_URL, REDIS_URL, and APP_ENCRYPTION_KEY are required');
    }

    const pool = new Pool({ connectionString: databaseUrl });
    const redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);
    const encKey = parseEncryptionKey(encHex);

    const webhookSecret = 'whsec_phase6_integration_secret';
    const verifiedWebhooks: Array<{
      type: string;
      user: string;
      risk: { score: number; status: string };
    }> = [];

    const receiver = Fastify({ logger: false });
    receiver.addContentTypeParser('application/json', { parseAs: 'string' }, (_req, body, done) => {
      done(null, body);
    });
    receiver.post('/hook', (req, reply) => {
      const rawBody = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
      const ok = verifyWebhookSignature({
        rawBody,
        timestampHeader: req.headers['x-watchtower-timestamp'] as string | undefined,
        signatureHeader: req.headers['x-watchtower-signature'] as string | undefined,
        secret: webhookSecret,
      });
      if (ok) {
        verifiedWebhooks.push(
          JSON.parse(rawBody) as {
            type: string;
            user: string;
            risk: { score: number; status: string };
          },
        );
      }
      return reply.code(ok ? 200 : 401).send({ ok });
    });
    const receiverAddr = await receiver.listen({ port: 0, host: '127.0.0.1' });

    const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
    settings.webhooks_enabled = true;

    const project = await repos.projects.createProject({
      name: `phase6-e2e-${Date.now().toString()}`,
      settings,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });
    const pk = generateApiKey('pk');
    const sk = generateApiKey('sk');
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: pk.keyHash,
      prefix: pk.prefix,
    });
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'sk',
      key_hash: sk.keyHash,
      prefix: sk.prefix,
    });
    await repos.responseAndReports.createWebhookEndpoint({
      project_id: project.id,
      url: `${receiverAddr}/hook`,
      secret_encrypted: encryptSecret(webhookSecret, encKey),
      event_types: ['high_risk_login'],
      active: true,
    });

    const detectionEngine = new DetectionEngine(repos);
    const graphService = new GraphService(repos);
    const realtimeHub = new RealtimeHub(jwtSecret);
    const webhookDispatcher = new WebhookDispatcher({ repos, encryptionKey: encKey });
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
      queueName: `wt-phase6-${Date.now().toString()}`,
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
      nodeEnv: 'development',
      realtimeHub,
      onEventStored: async (ev) => {
        await eventQueue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });

    const jwt = await signAdminSessionJwt(
      { sub: 'admin-int', email: 'admin@test', role: 'owner', project_ids: [project.id] },
      jwtSecret,
    );
    const ws = new WebSocket(`${address.replace('http://', 'ws://')}/ws?project_id=${project.id}`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${jwt}` },
    });
    const wsMessages: Array<{ type: string; score?: number; status?: string }> = [];
    ws.on('message', (buf) => {
      const text = Buffer.isBuffer(buf)
        ? buf.toString('utf8')
        : Array.isArray(buf)
          ? Buffer.concat(buf).toString('utf8')
          : Buffer.from(buf).toString('utf8');
      wsMessages.push(JSON.parse(text) as { type: string; score?: number; status?: string });
    });

    try {
      await new Promise<void>((resolve) => {
        ws.once('open', () => {
          resolve();
        });
      });

      await runSimulator({
        apiUrl: address,
        apiKey: pk.rawKey,
        scenario: 'compromise_chain',
        seed: 42,
        speed: 100,
        baseTimeMs: Date.now() - 60_000,
        targetUser: 'cc-e2e-user',
      });

      await eventQueue.waitForIdle(5000);
      await new Promise((resolve) => setTimeout(resolve, 150));

      // 1. Signed webhook received and logged
      expect(verifiedWebhooks).toHaveLength(1);
      expect(verifiedWebhooks[0]?.type).toBe('high_risk_login');
      expect(verifiedWebhooks[0]?.user).toBe('cc-e2e-user');
      expect(verifiedWebhooks[0]?.risk.score).toBe(85);
      expect(verifiedWebhooks[0]?.risk.status).toBe('CRITICAL');

      const deliveries = await repos.responseAndReports.listWebhookDeliveries(project.id);
      expect(deliveries).toHaveLength(1);
      expect(deliveries[0]?.status_code).toBe(200);

      // 2. WebSocket received risk_update and alert_created
      expect(
        wsMessages.some(
          (m) => m.type === 'risk_update' && m.score === 85 && m.status === 'CRITICAL',
        ),
      ).toBe(true);
      expect(wsMessages.some((m) => m.type === 'alert_created')).toBe(true);

      // 3. Decision API returns CRITICAL with reasons in < 100ms
      const t0 = performance.now();
      const decisionRes = await fetch(`${address}/v1/users/cc-e2e-user/risk`, {
        headers: { authorization: `Bearer ${sk.rawKey}` },
      });
      const decisionLatencyMs = performance.now() - t0;
      expect(decisionRes.status).toBe(200);
      expect(decisionLatencyMs).toBeLessThan(100);
      const decisionBody = (await decisionRes.json()) as {
        score: number;
        status: string;
        suggested_action: string;
        reasons: Array<{ signal: string }>;
      };
      expect(decisionBody.score).toBe(85);
      expect(decisionBody.status).toBe('CRITICAL');
      expect(decisionBody.suggested_action).toBe('limit');
      expect(decisionBody.reasons[0]?.signal).toBe('compromise_chain');
    } finally {
      ws.close();
      await eventQueue.close();
      await app.close();
      await receiver.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
      await redis.quit();
      await pool.end();
    }
  }, 30_000);
});
