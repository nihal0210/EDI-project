import crypto from 'node:crypto';
import { PassThrough } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { InMemoryKeyValueStorage, InMemoryQueueStore, WatchtowerClient } from '@watchtower/sdk';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  buildApp,
  createInMemoryRepositories,
  encryptSecret,
  ensureDefaultAdminUser,
  FixtureResolver,
  generateApiKey,
  generateProjectHmacSecret,
  GraphService,
  hashApiKey,
  InMemoryRateLimiter,
  parseEncryptionKey,
  runPrivacyRetentionJob,
  type HealthChecker,
  type RateLimiter,
} from '../src/index.js';

const TEST_ENC_KEY = parseEncryptionKey(
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
);

function createHealthOk(): HealthChecker {
  return {
    checkDatabase: () => Promise.resolve(true),
    checkRedis: () => Promise.resolve(true),
    checkMlService: () => Promise.resolve(false),
  };
}

describe('Phase 14 Hardening: privacy retention, 503 outage/SDK retry, key hashing, and PII-free logs', () => {
  it('deletes expired raw IPs after 30 days and expired events after project retention with fake clock', async () => {
    const repos = createInMemoryRepositories();
    const t0 = new Date('2026-10-01T10:00:00.000Z');
    const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
    settings.privacy.store_raw_ip = true;
    settings.privacy.raw_ip_retention_days = 30;
    settings.privacy.event_retention_days = 90;

    const project = await repos.projects.createProject({
      name: 'Retention Test',
      settings,
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });
    const pk = generateApiKey('pk');
    const keyRow = await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: pk.keyHash,
      prefix: pk.prefix,
      allowed_origins: [],
    });

    // Verify key hashing stores SHA-256 digest and never plaintext
    expect(keyRow.key_hash).toBe(hashApiKey(pk.rawKey));
    expect(keyRow.key_hash).not.toContain(pk.rawKey);
    expect(keyRow.key_hash).toHaveLength(64);

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(() => t0.getTime()),
      healthChecker: createHealthOk(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      nowFn: () => t0,
    });

    try {
      const ingestRes = await app.inject({
        method: 'POST',
        url: '/v1/events',
        headers: {
          authorization: `Bearer ${pk.rawKey}`,
          'x-debug-ip': '203.0.113.10',
        },
        payload: {
          events: [
            {
              event_id: crypto.randomUUID(),
              type: 'login_success',
              timestamp: t0.toISOString(),
              external_uid: 'ret-alice',
              session_id: 'sess-ret-1',
              device_id: 'dev-ret-1',
              status: 'ok',
              source: 'sdk',
            },
          ],
        },
      });
      expect(ingestRes.statusCode).toBe(200);

      // Before 30 days: raw IP and event both retained
      const day29 = new Date(t0.getTime() + 29 * 86_400_000);
      const res29 = await runPrivacyRetentionJob(repos, day29);
      expect(res29.total_raw_ips_cleared).toBe(0);
      expect(res29.total_events_deleted).toBe(0);
      expect((await repos.events.listEvents(project.id))[0]?.raw_ip).toBe('203.0.113.10');
      expect((await repos.entities.listIpEntities(project.id))[0]?.raw_ip).toBe('203.0.113.10');

      // After 30 days: raw IP cleared from events and ip_entities, ip_hash and events kept
      const day31 = new Date(t0.getTime() + 31 * 86_400_000);
      const res31 = await runPrivacyRetentionJob(repos, day31);
      expect(res31.total_raw_ips_cleared).toBe(2);
      expect(res31.total_events_deleted).toBe(0);
      expect((await repos.events.listEvents(project.id))[0]?.raw_ip).toBeNull();
      const ipRow = (await repos.entities.listIpEntities(project.id))[0];
      expect(ipRow?.raw_ip).toBeNull();
      expect(ipRow?.ip_hash).toHaveLength(64);

      // After 90 days: event deleted per project retention
      const day91 = new Date(t0.getTime() + 91 * 86_400_000);
      const res91 = await runPrivacyRetentionJob(repos, day91);
      expect(res91.total_events_deleted).toBe(1);
      expect(await repos.events.listEvents(project.id)).toHaveLength(0);
    } finally {
      await app.close();
    }
  });

  it('returns 503 on Redis/DB outage and Watchtower SDK retries until ingestion recovers', async () => {
    const repos = createInMemoryRepositories();
    const t0 = new Date('2026-12-10T10:00:00.000Z');
    const project = await repos.projects.createProject({
      name: 'Outage Retry Project',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
    });
    const pk = generateApiKey('pk');
    await repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: pk.keyHash,
      prefix: pk.prefix,
      allowed_origins: [],
    });

    let redisDown = true;
    const flakyLimiter: RateLimiter = {
      check() {
        if (redisDown) {
          return Promise.reject(new Error('ECONNREFUSED redis'));
        }
        return Promise.resolve({ allowed: true, remaining: 99, resetAtMs: t0.getTime() + 60_000 });
      },
    };

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: flakyLimiter,
      healthChecker: createHealthOk(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      nowFn: () => t0,
    });
    const apiAddress = await app.listen({ port: 0, host: '127.0.0.1' });

    let attempts = 0;
    const seenStatuses: number[] = [];
    const client = new WatchtowerClient({
      apiUrl: apiAddress,
      apiKey: pk.rawKey,
      flushIntervalMs: 0,
      maxRetries: 3,
      baseRetryDelayMs: 1,
      sleepFn: () => Promise.resolve(),
      nowFn: () => t0.getTime(),
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      fetchFn: async (input, init) => {
        attempts += 1;
        if (attempts >= 3) {
          redisDown = false;
        }
        const res = await fetch(input, init);
        seenStatuses.push(res.status);
        return res;
      },
    });

    try {
      client.identify('outage-user');
      client.track('login_success', { status: 'ok' });
      const summary = await client.flush();

      expect(seenStatuses).toEqual([503, 503, 200]);
      expect(summary).toEqual({ sent: 1, queued: 0, dropped: 0 });
      expect(await repos.events.listEvents(project.id)).toHaveLength(1);
    } finally {
      await client.shutdown();
      await app.close();
    }
  });

  it('never logs emails, passwords, raw IPs, or bearer/session tokens', async () => {
    const repos = createInMemoryRepositories();
    const seeded = await ensureDefaultAdminUser({
      repos,
      encryptionKey: TEST_ENC_KEY,
      email: 'secret-admin@watchtower.test',
      password: 'SuperSecretPassword!999',
      projectName: 'Log Redaction Project',
    });

    const logChunks: string[] = [];
    const logStream = new PassThrough();
    logStream.on('data', (chunk: Buffer) => {
      logChunks.push(chunk.toString('utf8'));
    });

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: createHealthOk(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      graphService: new GraphService(repos),
      logger: { stream: logStream },
    });

    try {
      const loginRes = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: { email: 'secret-admin@watchtower.test', password: 'SuperSecretPassword!999' },
      });
      expect(loginRes.statusCode).toBe(200);

      const ingestRes = await app.inject({
        method: 'POST',
        url: '/v1/events',
        headers: {
          authorization: `Bearer ${seeded.pkPlain ?? ''}`,
          'x-debug-ip': '203.0.113.77',
          origin: 'http://localhost:5173',
        },
        payload: {
          events: [
            {
              event_id: crypto.randomUUID(),
              type: 'login_success',
              timestamp: new Date().toISOString(),
              external_uid: 'uid-log-check',
              session_id: 'sess-log-1',
              device_id: 'dev-log-1',
              status: 'ok',
              source: 'sdk',
            },
          ],
        },
      });
      expect(ingestRes.statusCode).toBe(200);

      const allLogs = logChunks.join('');
      expect(allLogs.length).toBeGreaterThan(20);
      expect(allLogs).not.toContain(seeded.pkPlain ?? 'pk_');
      expect(allLogs).not.toContain('203.0.113.77');
      expect(allLogs).not.toContain('secret-admin@watchtower.test');
      expect(allLogs).not.toContain('SuperSecretPassword!999');
    } finally {
      await app.close();
      logStream.end();
    }
  });
});
