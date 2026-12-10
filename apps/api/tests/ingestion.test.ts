import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { buildApp } from '../src/app.js';
import {
  decryptSecret,
  encryptSecret,
  generateApiKey,
  generateProjectHmacSecret,
  parseEncryptionKey,
} from '../src/crypto/secrets.js';
import { createInMemoryRepositories, type RepositoryRegistry } from '../src/db/index.js';
import { FixtureResolver } from '../src/enrichment/geo.js';
import { parseUserAgent } from '../src/enrichment/ua.js';
import { StaticHealthChecker } from '../src/health.js';
import { InMemoryRateLimiter } from '../src/ingestion/rateLimit.js';

const TEST_ENC_KEY = parseEncryptionKey(
  '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
);
const FIXED_NOW = new Date('2026-12-10T10:00:00.000Z');

async function seedProjectAndKey(
  repos: RepositoryRegistry,
  options: {
    name?: string;
    storeRawIp?: boolean;
    kind?: 'pk' | 'sk';
    allowedOrigins?: string[];
  } = {},
) {
  const settings = structuredClone(DEFAULT_PROJECT_SETTINGS);
  settings.privacy.store_raw_ip = options.storeRawIp ?? false;
  const project = await repos.projects.createProject({
    name: options.name ?? 'Test Project',
    settings,
    hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), TEST_ENC_KEY),
  });
  const keyPair = generateApiKey(options.kind ?? 'pk');
  const keyRow = await repos.projects.createApiKey({
    project_id: project.id,
    kind: options.kind ?? 'pk',
    key_hash: keyPair.keyHash,
    prefix: keyPair.prefix,
    allowed_origins: options.allowedOrigins ?? [],
  });
  return { project, keyRow, rawKey: keyPair.rawKey };
}

function makeValidEvent(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    event_id: crypto.randomUUID(),
    type: 'login_success',
    timestamp: '2026-12-10T09:59:00.000Z',
    external_uid: 'alice',
    session_id: 'sess-1',
    device_id: 'dev-1',
    status: 'ok',
    source: 'sdk',
    ...overrides,
  };
}

describe('Phase 2: Crypto, Geo, and UA enrichment', () => {
  it('encrypts and decrypts secrets cleanly', () => {
    const encrypted = encryptSecret('my-secret-value', TEST_ENC_KEY);
    expect(encrypted).not.toContain('my-secret-value');
    expect(decryptSecret(encrypted, TEST_ENC_KEY)).toBe('my-secret-value');
  });

  it('resolves fixture cities and ASNs accurately', async () => {
    const resolver = new FixtureResolver();
    const pune = await resolver.resolve('203.0.113.10');
    expect(pune).toEqual({
      country: 'IN',
      city: 'Pune',
      lat: 18.52,
      lon: 73.86,
      asn: 9829,
      isp: 'BSNL Broadband',
    });

    const london = await resolver.resolve('198.51.100.10');
    expect(london.country).toBe('GB');
    expect(london.city).toBe('London');
    expect(london.asn).toBe(2856);
  });

  it('parses browser and CLI/bot user agents', () => {
    const chrome = parseUserAgent(
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
    );
    expect(chrome.browser).toBe('Chrome');
    expect(chrome.os).toBe('Windows');
    expect(chrome.deviceClass).toBe('desktop');

    const curl = parseUserAgent('curl/8.5.0');
    expect(curl.browser).toBe('curl');
    expect(curl.deviceClass).toBe('bot');
  });
});

describe('Phase 2: Ingestion API', () => {
  it('accepts valid batches, handles mixed valid/invalid, and deduplicates retries', async () => {
    const repos = createInMemoryRepositories();
    const { project, rawKey } = await seedProjectAndKey(repos);
    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(() => FIXED_NOW.getTime()),
      healthChecker: new StaticHealthChecker(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      nowFn: () => FIXED_NOW,
    });

    const ev1 = makeValidEvent({ timestamp: '2026-12-10T09:59:10.000Z' });
    const ev2 = makeValidEvent({ timestamp: '2026-12-10T09:59:00.000Z' });
    const bad = { event_id: 'not-a-uuid', type: 'invalid_type', timestamp: 'bad', source: 'sdk' };

    const res1 = await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: {
        authorization: `Bearer ${rawKey}`,
        'x-debug-ip': '203.0.113.10',
        'user-agent': 'Mozilla/5.0 Chrome/131.0.0.0',
      },
      payload: { events: [ev1, bad, ev2] },
    });

    expect(res1.statusCode).toBe(200);
    const body1 = res1.json<{
      accepted: number;
      duplicates: number;
      rejected: Array<{ index: number; reason: string }>;
    }>();
    expect(body1.accepted).toBe(2);
    expect(body1.duplicates).toBe(0);
    expect(body1.rejected).toHaveLength(1);
    expect(body1.rejected[0]?.index).toBe(1);

    // Retry the exact same two valid events -> both deduplicated
    const res2 = await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: {
        authorization: `Bearer ${rawKey}`,
        'x-debug-ip': '203.0.113.10',
      },
      payload: { events: [ev1, ev2] },
    });
    expect(res2.statusCode).toBe(200);
    expect(res2.json()).toEqual({ accepted: 0, duplicates: 2, rejected: [] });

    // Confirm stored events and enriched IP without raw IP
    const storedEvents = await repos.events.listEvents(project.id);
    expect(storedEvents).toHaveLength(2);
    // Stored in timestamp order (ev2 before ev1)
    expect(storedEvents[0]?.event_id).toBe(ev2['event_id']);
    expect(storedEvents[1]?.event_id).toBe(ev1['event_id']);
    expect(storedEvents[0]?.raw_ip).toBeNull();

    const ips = await repos.entities.listIpEntities(project.id);
    expect(ips).toHaveLength(1);
    expect(ips[0]?.city).toBe('Pune');
    expect(ips[0]?.asn).toBe(9829);
    expect(ips[0]?.raw_ip).toBeNull();

    await app.close();
  });

  it('produces identical ip_hash within a project and different ip_hash across projects, and respects store_raw_ip', async () => {
    const repos = createInMemoryRepositories();
    const tenantA = await seedProjectAndKey(repos, { name: 'A', storeRawIp: false });
    const tenantB = await seedProjectAndKey(repos, { name: 'B', storeRawIp: true });

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: new StaticHealthChecker(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      nowFn: () => FIXED_NOW,
    });

    await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: { authorization: `Bearer ${tenantA.rawKey}`, 'x-debug-ip': '203.0.113.20' },
      payload: { events: [makeValidEvent(), makeValidEvent()] },
    });
    await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: { authorization: `Bearer ${tenantB.rawKey}`, 'x-debug-ip': '203.0.113.20' },
      payload: { events: [makeValidEvent()] },
    });

    const ipsA = await repos.entities.listIpEntities(tenantA.project.id);
    const ipsB = await repos.entities.listIpEntities(tenantB.project.id);
    expect(ipsA).toHaveLength(1);
    expect(ipsB).toHaveLength(1);
    expect(ipsA[0]?.ip_hash).not.toBe(ipsB[0]?.ip_hash);
    expect(ipsA[0]?.raw_ip).toBeNull();
    expect(ipsB[0]?.raw_ip).toBe('203.0.113.20');

    await app.close();
  });

  it('ignores X-Debug-IP in production mode', async () => {
    const repos = createInMemoryRepositories();
    const { project, rawKey } = await seedProjectAndKey(repos);

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: new StaticHealthChecker(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'production',
      nowFn: () => FIXED_NOW,
    });

    const res = await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: {
        authorization: `Bearer ${rawKey}`,
        'x-debug-ip': '198.51.100.10', // London debug IP must be ignored in production
      },
      payload: { events: [makeValidEvent()] },
    });
    expect(res.statusCode).toBe(200);

    const ips = await repos.entities.listIpEntities(project.id);
    expect(ips).toHaveLength(1);
    // In inject without X-Debug-IP honored, IP is 127.0.0.1 (Localhost), NOT London!
    expect(ips[0]?.city).toBe('Localhost');

    await app.close();
  });

  it('enforces auth (401), pk_ origin check (403), rate limiting (429), and payload size limit (413)', async () => {
    const repos = createInMemoryRepositories();
    const { project, keyRow, rawKey } = await seedProjectAndKey(repos, {
      kind: 'pk',
      allowedOrigins: ['https://app.example.com'],
    });
    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(() => FIXED_NOW.getTime()),
      healthChecker: new StaticHealthChecker(),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'development',
      rateLimitMax: 2,
      rateLimitWindowSeconds: 60,
      nowFn: () => FIXED_NOW,
    });

    // Missing / invalid key -> 401
    expect(
      (await app.inject({ method: 'POST', url: '/v1/events', payload: { events: [] } })).statusCode,
    ).toBe(401);
    expect(
      (
        await app.inject({
          method: 'POST',
          url: '/v1/events',
          headers: { authorization: 'Bearer pk_invalid' },
          payload: { events: [makeValidEvent()] },
        })
      ).statusCode,
    ).toBe(401);

    // Disallowed origin on pk_ -> 403
    expect(
      (
        await app.inject({
          method: 'POST',
          url: '/v1/events',
          headers: { authorization: `Bearer ${rawKey}`, origin: 'https://evil.example' },
          payload: { events: [makeValidEvent()] },
        })
      ).statusCode,
    ).toBe(403);

    // Allowed origin succeeds twice, 3rd hits rate limit 429
    for (let i = 0; i < 2; i += 1) {
      const okRes = await app.inject({
        method: 'POST',
        url: '/v1/events',
        headers: { authorization: `Bearer ${rawKey}`, origin: 'https://app.example.com' },
        payload: { events: [makeValidEvent()] },
      });
      expect(okRes.statusCode).toBe(200);
    }

    const rateLimited = await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: { authorization: `Bearer ${rawKey}`, origin: 'https://app.example.com' },
      payload: { events: [makeValidEvent()] },
    });
    expect(rateLimited.statusCode).toBe(429);

    // Oversized payload (> 256 KB) -> 413
    const hugeRes = await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: {
        authorization: `Bearer ${rawKey}`,
        origin: 'https://app.example.com',
        'content-type': 'application/json',
      },
      payload: JSON.stringify({ events: [makeValidEvent({ meta: { pad: 'a'.repeat(300_000) } })] }),
    });
    expect(hugeRes.statusCode).toBe(413);

    // Revoke key -> 401
    await repos.projects.revokeApiKey(project.id, keyRow.id, FIXED_NOW);
    const revokedRes = await app.inject({
      method: 'POST',
      url: '/v1/events',
      headers: { authorization: `Bearer ${rawKey}`, origin: 'https://app.example.com' },
      payload: { events: [makeValidEvent()] },
    });
    expect(revokedRes.statusCode).toBe(401);

    await app.close();
  });

  it('reports health status from GET /v1/health', async () => {
    const repos = createInMemoryRepositories();
    const healthyApp = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: new StaticHealthChecker({ database: true, redis: true, mlService: false }),
      encryptionKey: TEST_ENC_KEY,
      nodeEnv: 'test',
    });

    const ok = await healthyApp.inject({ method: 'GET', url: '/v1/health' });
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toEqual({
      status: 'ok',
      database: 'ok',
      redis: 'ok',
      ml_service: 'unavailable',
    });
    await healthyApp.close();
  });
});
