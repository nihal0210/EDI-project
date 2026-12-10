import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { deleteApp } from 'firebase/app';
import { deleteApp as deleteAdminApp } from 'firebase-admin/app';
import { getAuth as getAdminAuth } from 'firebase-admin/auth';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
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
} from '@watchtower/api';
import {
  hashIdentifier,
  InMemoryKeyValueStorage,
  InMemoryQueueStore,
  WatchtowerClient,
} from '@watchtower/sdk';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { createDemoAuthController } from '../../src/authController.js';
import { initDemoFirebase } from '../../src/firebase.js';
import { initDemoAdminApp, seedDemoUsers } from '../../src/seed.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

describe('Phase 3: Demo app + Firebase Auth Emulator + Watchtower SDK + PostgreSQL', () => {
  it('captures login_failed, login_success, and logout with device_id and session_id in Postgres', async () => {
    const databaseUrl = process.env['DATABASE_URL'];
    const redisUrl = process.env['REDIS_URL'];
    const encHex = process.env['APP_ENCRYPTION_KEY'];
    if (!databaseUrl || !redisUrl || !encHex) {
      throw new Error('DATABASE_URL, REDIS_URL, and APP_ENCRYPTION_KEY are required');
    }

    const authEmulatorHost = process.env['FIREBASE_AUTH_EMULATOR_HOST'] ?? '127.0.0.1:9099';
    process.env['FIREBASE_AUTH_EMULATOR_HOST'] = authEmulatorHost;

    const pool = new Pool({ connectionString: databaseUrl });
    const redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);
    const encKey = parseEncryptionKey(encHex);

    const project = await repos.projects.createProject({
      name: `phase3-emulator-${Date.now().toString()}`,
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
      queueName: `wt-demo-emu-${Date.now().toString()}`,
    });

    const apiApp = buildApp({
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
    const apiAddress = await apiApp.listen({ port: 0, host: '127.0.0.1' });

    const adminApp = initDemoAdminApp({ projectId: 'watchtower-demo-victim' });
    const { app: clientApp, auth: clientAuth } = initDemoFirebase({
      firebaseOptions: {
        apiKey: 'demo-emulator-api-key',
        authDomain: 'localhost',
        projectId: 'watchtower-demo-victim',
      },
      authEmulatorHost,
    });

    const wtClient = new WatchtowerClient({
      apiUrl: apiAddress,
      apiKey: keyPair.rawKey,
      flushIntervalMs: 0,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
    });

    try {
      const seeded = await seedDemoUsers(getAdminAuth(adminApp));
      expect(seeded).toEqual(['alice', 'bob', 'carol', 'dave', 'eve']);

      const controller = createDemoAuthController(clientAuth, wtClient);

      // 1. Trigger a real Firebase Auth login failure
      await expect(controller.signIn('alice@demo.test', 'wrong-password-999')).rejects.toThrow();

      // 2. Log in with seeded user credentials
      const cred = await controller.signIn('alice@demo.test', 'demo-password-123');
      expect(cred.user.uid).toBe('alice');

      // Allow onAuthStateChanged callback to enqueue login_success before flushing
      await new Promise((resolve) => setTimeout(resolve, 50));
      await wtClient.flush();

      // 3. Log out
      await controller.logOut();
      await new Promise((resolve) => setTimeout(resolve, 50));
      await wtClient.flush();

      const storedEvents = await repos.events.listEvents(project.id);
      const eventTypes = storedEvents.map((e) => e.type);
      expect(eventTypes).toContain('login_failed');
      expect(eventTypes).toContain('login_success');
      expect(eventTypes).toContain('logout');

      const failedEv = storedEvents.find((e) => e.type === 'login_failed');
      expect(failedEv?.status).toBe('failed');
      expect(failedEv?.error_code).toMatch(/^auth\//);
      const expectedIdentifierHash = await hashIdentifier('alice@demo.test');
      expect(failedEv?.meta?.['identifier_hash']).toBe(expectedIdentifierHash);
      expect(JSON.stringify(storedEvents)).not.toContain('alice@demo.test');
      expect(JSON.stringify(storedEvents)).not.toContain('demo-password-123');
      expect(JSON.stringify(storedEvents)).not.toContain('wrong-password-999');

      const aliceUser = await repos.entities.getMonitoredUserByExternalUid(project.id, 'alice');
      expect(aliceUser).not.toBeNull();
      if (!aliceUser) throw new Error('Expected alice user row');

      const devices = await repos.entities.listDevicesByUser(project.id, aliceUser.id);
      expect(devices).toHaveLength(1);
      expect(devices[0]?.device_key).toBe(wtClient.deviceId);

      const sessions = await repos.entities.listSessionsByUser(project.id, aliceUser.id);
      expect(sessions).toHaveLength(1);
      expect(sessions[0]?.session_key).toBe(wtClient.sessionId);
      expect(sessions[0]?.ended_at).not.toBeNull();

      const loginEv = storedEvents.find((e) => e.type === 'login_success');
      expect(loginEv?.device_id).toBe(devices[0]?.id);
      expect(loginEv?.session_id).toBe(sessions[0]?.id);

      // Phase 4 integration: verify BullMQ worker built USER, SESSION, DEVICE, IP nodes and edges
      await eventQueue.waitForIdle(5000);
      const graphService = new GraphService(repos);
      const graphSnap = await graphService.getGraphAt(project.id, new Date(Date.now() + 60_000));
      expect(graphSnap.nodes.some((n) => n.type === 'USER' && n.label === 'alice')).toBe(true);
      expect(graphSnap.nodes.some((n) => n.type === 'SESSION')).toBe(true);
      expect(graphSnap.nodes.some((n) => n.type === 'DEVICE')).toBe(true);
      expect(graphSnap.nodes.some((n) => n.type === 'IP')).toBe(true);
      expect(graphSnap.edges.map((e) => e.relation)).toEqual(
        expect.arrayContaining([
          'MONITORS',
          'HAS_SESSION',
          'USES_DEVICE',
          'BOUND_TO_IP',
          'OBSERVED_AT',
        ]),
      );
    } finally {
      await wtClient.shutdown();
      await deleteApp(clientApp);
      await deleteAdminApp(adminApp);
      await eventQueue.close();
      await apiApp.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
      await redis.quit();
      await pool.end();
    }
  }, 30_000);
});
