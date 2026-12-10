import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import Fastify from 'fastify';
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
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
  RealtimeHub,
  verifyWebhookSignature,
  WebhookDispatcher,
} from '../../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: path.resolve(currentDir, '../../../../.env') });

describe('Phase 8 Integration: Flagship Content Protection + Webhooks + Decision API (PostgreSQL + Redis)', () => {
  let pool: Pool;
  let redis: Redis;
  let queue: BullMqEventQueue;
  let appClose: () => Promise<void>;
  let receiverClose: () => Promise<void>;
  let apiUrl: string;
  let pkKey: string;
  let skKey: string;
  let projectId: string;
  let repos: ReturnType<typeof createPgRepositories>;
  const receivedHooks: Array<{ type: string; user: string; verified: boolean }> = [];
  const webhookSecret = 'whsec_phase8_integration_secret';

  beforeAll(async () => {
    const databaseUrl =
      process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
    const encKey = parseEncryptionKey(
      process.env['APP_ENCRYPTION_KEY'] ??
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );
    const jwtSecret = process.env['SESSION_JWT_SECRET'] ?? 'phase8-jwt-secret';

    pool = new Pool({ connectionString: databaseUrl });
    redis = new Redis(redisUrl);
    repos = createPgRepositories(pool);

    const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
    settings.webhooks_enabled = true;
    const project = await repos.projects.createProject({
      name: `Phase8 Integration ${crypto.randomUUID().slice(0, 8)}`,
      settings,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });
    projectId = project.id;

    const pkPair = generateApiKey('pk');
    const skPair = generateApiKey('sk');
    pkKey = pkPair.rawKey;
    skKey = skPair.rawKey;

    await repos.projects.createApiKey({
      project_id: projectId,
      kind: 'pk',
      key_hash: pkPair.keyHash,
      prefix: pkPair.prefix,
      allowed_origins: [],
    });
    await repos.projects.createApiKey({
      project_id: projectId,
      kind: 'sk',
      key_hash: skPair.keyHash,
      prefix: skPair.prefix,
    });

    const receiver = Fastify({ logger: false });
    receiver.addContentTypeParser('application/json', { parseAs: 'string' }, (_req, body, done) => {
      done(null, body);
    });
    receiver.post('/hook', (request, reply) => {
      const rawBody =
        typeof request.body === 'string' ? request.body : JSON.stringify(request.body);
      const verified = verifyWebhookSignature({
        rawBody,
        timestampHeader: request.headers['x-watchtower-timestamp'] as string | undefined,
        signatureHeader: request.headers['x-watchtower-signature'] as string | undefined,
        secret: webhookSecret,
      });
      const parsed = JSON.parse(rawBody) as { type: string; user: string };
      receivedHooks.push({ type: parsed.type, user: parsed.user, verified });
      return reply.code(200).send({ ok: true });
    });
    const receiverAddr = await receiver.listen({ port: 0, host: '127.0.0.1' });
    receiverClose = () => receiver.close();

    await repos.responseAndReports.createWebhookEndpoint({
      project_id: projectId,
      url: `${receiverAddr}/hook`,
      secret_encrypted: encryptSecret(webhookSecret, encKey),
      event_types: ['account_sharing_suspected', 'scraping_suspected'],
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

    queue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `phase8-int-${crypto.randomUUID().slice(0, 8)}`,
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
      jwtSecret,
      graphService,
      realtimeHub,
      webhookDispatcher,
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
    await receiverClose();
    await queue.close();
    await redis.quit();
    await pool.end();
  });

  async function waitForSignal(externalUid: string, signalType: string): Promise<void> {
    const user = await repos.entities.getMonitoredUserByExternalUid(projectId, externalUid);
    const deadline = Date.now() + 8_000;
    while (Date.now() < deadline) {
      if (user) {
        const signals = await repos.detection.listSignals(projectId, user.id);
        if (signals.some((s) => s.signal_type === signalType)) return;
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error(`Timed out waiting for signal ${signalType} on ${externalUid}`);
  }

  it('alerts on sharing and scraping scenarios, keeps hard negatives clean, and delivers signed flagship webhooks', async () => {
    const baseMs = Date.now() - 120_000;

    // (a) & (c): Same home network (benign_two_devices_home) stays clean; benign_travel stays non-CRITICAL
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'benign_two_devices_home',
      seed: 101,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-home-hh',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'benign_travel',
      seed: 102,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-travel-benign',
    });

    // (b): Run all 5 Phase 8 attack scenarios cleanly
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'account_sharing',
      seed: 201,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-sharer',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'device_hopping',
      seed: 202,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-hopper',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'scraping_realtime_exceeded',
      seed: 203,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-fast-scraper',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'sequential_sweep',
      seed: 204,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-sweeper',
    });
    await runSimulator({
      apiUrl,
      apiKey: pkKey,
      scenario: 'bot_user_agent',
      seed: 205,
      speed: 100,
      baseTimeMs: baseMs,
      targetUser: 'u-bot-ua',
    });

    await waitForSignal('u-sharer', 'account_sharing_suspected');
    await waitForSignal('u-hopper', 'account_sharing_suspected');
    await waitForSignal('u-fast-scraper', 'faster_than_realtime');
    await waitForSignal('u-sweeper', 'sequential_sweep');
    await waitForSignal('u-bot-ua', 'automation_user_agent');

    // Verify Decision API includes sharing_score for u-sharer
    const riskRes = await fetch(`${apiUrl}/v1/users/u-sharer/risk`, {
      headers: { authorization: `Bearer ${skKey}` },
    });
    expect(riskRes.status).toBe(200);
    const riskBody = (await riskRes.json()) as { sharing_score: number; status: string };
    expect(riskBody.sharing_score).toBeGreaterThanOrEqual(0.5);

    // Verify hard negatives did NOT produce alerts or CRITICAL status
    for (const negUid of ['u-home-hh', 'u-travel-benign']) {
      const negUser = await repos.entities.getMonitoredUserByExternalUid(projectId, negUid);
      expect(negUser).toBeTruthy();
      expect(negUser?.current_status).not.toBe('CRITICAL');
      const negAlerts = await repos.detection.listAlerts(projectId, { user_id: negUser?.id });
      expect(negAlerts).toHaveLength(0);
    }

    // (d) Verify signed webhooks delivered for both account_sharing_suspected and scraping_suspected
    const hookDeadline = Date.now() + 5_000;
    while (
      Date.now() < hookDeadline &&
      (!receivedHooks.some((h) => h.type === 'account_sharing_suspected') ||
        !receivedHooks.some((h) => h.type === 'scraping_suspected'))
    ) {
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(receivedHooks.some((h) => h.type === 'account_sharing_suspected' && h.verified)).toBe(
      true,
    );
    expect(receivedHooks.some((h) => h.type === 'scraping_suspected' && h.verified)).toBe(true);
  });
});
