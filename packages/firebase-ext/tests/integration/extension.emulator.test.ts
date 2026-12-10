import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { deleteApp, initializeApp } from 'firebase/app';
import { connectAuthEmulator, getAuth, signInWithEmailAndPassword } from 'firebase/auth';
import {
  deleteApp as deleteAdminApp,
  initializeApp as initializeAdminApp,
} from 'firebase-admin/app';
import { getAuth as getAdminAuth } from 'firebase-admin/auth';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { describe, expect, it } from 'vitest';
import {
  buildApp,
  BullMqEventQueue,
  createPgRepositories,
  DetectionEngine,
  encryptSecret,
  ensureDefaultAdminUser,
  FixtureResolver,
  generateApiKey,
  GraphService,
  LiveHealthChecker,
  parseEncryptionKey,
  RedisRateLimiter,
  ResponseCoordinator,
} from '@watchtower/api';
import { InMemoryKeyValueStorage, InMemoryQueueStore, WatchtowerClient } from '@watchtower/sdk';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const rootEnvPath = path.resolve(currentDir, '../../../../.env');
if (fs.existsSync(rootEnvPath)) {
  dotenv.config({ path: rootEnvPath });
}

function extractCookieHeader(setCookie: string | string[] | undefined): string {
  const arr = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  const session = arr.find((c) => c.startsWith('watchtower_session='));
  return session ? (session.split(';')[0] ?? '') : '';
}

async function pollUntil<T>(
  fn: () => Promise<T | null | undefined>,
  timeoutMs = 15_000,
  intervalMs = 200,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fn();
    if (val !== null && val !== undefined) return val;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Timed out after ${String(timeoutMs)}ms waiting for condition`);
}

describe('Phase 12 Integration: Firebase Auth + Functions Emulators, SDK + Extension Graph Convergence & Write-Back', () => {
  it('forwards onUserCreate, onUserDelete, and issueContentGrant; converges SDK + extension in graph; executes write-back', async () => {
    const databaseUrl =
      process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
    const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
    const encHex =
      process.env['APP_ENCRYPTION_KEY'] ??
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    const jwtSecret = process.env['SESSION_JWT_SECRET'] ?? 'phase12-emu-jwt-secret';

    const authEmulatorHost = process.env['FIREBASE_AUTH_EMULATOR_HOST'] ?? '127.0.0.1:9199';
    process.env['FIREBASE_AUTH_EMULATOR_HOST'] = authEmulatorHost;
    const functionsUrl =
      process.env['FIREBASE_FUNCTIONS_EMULATOR_URL'] ??
      'http://127.0.0.1:5101/watchtower-demo-victim/us-central1';

    const pool = new Pool({ connectionString: databaseUrl });
    const redis = new Redis(redisUrl);
    const repos = createPgRepositories(pool);
    const encKey = parseEncryptionKey(encHex);

    const runId = crypto.randomUUID().slice(0, 8);
    const adminEmail = `phase12-admin-${runId}@watchtower.test`;
    const adminPassword = `Phase12Pass!${runId}`;
    const seeded = await ensureDefaultAdminUser({
      repos,
      encryptionKey: encKey,
      email: adminEmail,
      password: adminPassword,
      projectName: `Phase12 Ext Project ${runId}`,
    });
    const projectId = seeded.project.id;
    const unrestrictedPk = generateApiKey('pk');
    await repos.projects.createApiKey({
      project_id: projectId,
      kind: 'pk',
      key_hash: unrestrictedPk.keyHash,
      prefix: unrestrictedPk.prefix,
      allowed_origins: [],
    });
    const pkPlain = unrestrictedPk.rawKey;
    const skPlain = seeded.skPlain ?? '';
    expect(pkPlain.startsWith('pk_')).toBe(true);
    expect(skPlain.startsWith('sk_')).toBe(true);

    // Ensure clean project settings (writeback off initially)
    await repos.projects.updateProjectSettings(
      projectId,
      structuredClone(DEFAULT_PROJECT_SETTINGS),
    );
    // Also ensure encryption secret is valid (already done by seed, keep variable clean)
    expect(encryptSecret('ok', encKey).length).toBeGreaterThan(0);

    const detectionEngine = new DetectionEngine(repos);
    const graphService = new GraphService(repos);
    const coordinator = new ResponseCoordinator({
      repos,
      detectionEngine,
      graphService,
    });
    const eventQueue = new BullMqEventQueue({
      redisUrl,
      repos,
      queueName: `wt-phase12-${runId}`,
      hooks: {
        onEventProcessed: async (event) => {
          await coordinator.handleProcessedEvent(event);
        },
      },
    });

    const apiApp = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new RedisRateLimiter(redis),
      healthChecker: new LiveHealthChecker(pool, redis),
      encryptionKey: encKey,
      jwtSecret,
      graphService,
      nodeEnv: 'development',
      onEventStored: async (ev) => {
        await eventQueue.enqueue({ projectId: ev.project_id, eventId: ev.id });
      },
    });
    const apiAddress = await apiApp.listen({ port: 0, host: '127.0.0.1' });

    const runtimeConfigPath = path.join(os.tmpdir(), 'watchtower-ext-emulator-config.json');
    fs.writeFileSync(
      runtimeConfigPath,
      JSON.stringify({
        watchtowerUrl: apiAddress,
        watchtowerSk: skPlain,
        firebaseProjectId: 'watchtower-demo-victim',
      }),
    );

    const adminApp = initializeAdminApp(
      { projectId: 'watchtower-demo-victim' },
      `phase12-admin-${runId}`,
    );
    const adminAuth = getAdminAuth(adminApp);

    const clientApp = initializeApp(
      {
        apiKey: 'demo-emulator-api-key',
        authDomain: 'localhost',
        projectId: 'watchtower-demo-victim',
      },
      `phase12-client-${runId}`,
    );
    const clientAuth = getAuth(clientApp);
    connectAuthEmulator(clientAuth, `http://${authEmulatorHost}`, { disableWarnings: true });

    const wtClient = new WatchtowerClient({
      apiUrl: apiAddress,
      apiKey: pkPlain,
      flushIntervalMs: 0,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
    });

    const aliceUid = `ext-alice-${runId}`;
    const bobUid = `ext-bob-${runId}`;

    try {
      // 1. Creating user in Auth Emulator triggers onUserCreate Cloud Function -> signup (extension)
      await adminAuth.createUser({
        uid: aliceUid,
        email: `${aliceUid}@demo.test`,
        password: 'demo-password-123',
        emailVerified: true,
      });

      const signupEvent = await pollUntil(async () => {
        const events = await repos.events.listEvents(projectId);
        return events.find((e) => e.type === 'signup' && e.source === 'extension');
      });
      expect(signupEvent.source).toBe('extension');
      expect(signupEvent.meta?.['trigger']).toBe('auth.user.create');

      // 2. Client SDK login + WatchtowerClient emits login_success (sdk) for the same user
      const aliceCred = await signInWithEmailAndPassword(
        clientAuth,
        `${aliceUid}@demo.test`,
        'demo-password-123',
      );
      wtClient.identify(aliceCred.user.uid);
      wtClient.track('login_success', { status: 'ok' });
      const flushRes = await wtClient.flush();
      expect(flushRes.sent).toBe(1);

      // 3. Real issueContentGrant Cloud Function verifies ID token & forwards resource_access (extension)
      const aliceIdToken = await aliceCred.user.getIdToken();
      const grantRes = await fetch(`${functionsUrl}/issueContentGrant`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${aliceIdToken}`,
        },
        body: JSON.stringify({
          resource: 'finance/report',
          event_type: 'resource_access',
          grant_id: `grant-${runId}`,
        }),
      });
      expect(grantRes.status).toBe(200);
      const grantJson = (await grantRes.json()) as {
        ok: boolean;
        uid: string;
        forwarded: { accepted: number; type: string };
      };
      expect(grantJson.ok).toBe(true);
      expect(grantJson.uid).toBe(aliceUid);
      expect(grantJson.forwarded.accepted).toBe(1);
      expect(grantJson.forwarded.type).toBe('resource_access');

      // 4. Verify SDK + Extension converged onto one MonitoredUser and one USER graph node
      await eventQueue.waitForIdle(8_000);

      const allUsers = await repos.entities.listMonitoredUsers(projectId);
      const aliceUsers = allUsers.filter((u) => u.external_uid === aliceUid);
      expect(aliceUsers).toHaveLength(1);
      const aliceRow = aliceUsers[0];
      if (!aliceRow) throw new Error('Expected single converged MonitoredUser row');

      const aliceEvents = await repos.events.listEvents(projectId, { user_id: aliceRow.id });
      const sources = new Set(aliceEvents.map((e) => e.source));
      expect(sources.has('sdk')).toBe(true);
      expect(sources.has('extension')).toBe(true);

      const graphSnap = await graphService.getGraphAt(projectId, new Date(Date.now() + 60_000));
      const userNodes = graphSnap.nodes.filter((n) => n.type === 'USER' && n.label === aliceUid);
      expect(userNodes).toHaveLength(1);
      expect(graphSnap.nodes.some((n) => n.type === 'DEVICE')).toBe(true);
      expect(graphSnap.nodes.some((n) => n.type === 'SESSION')).toBe(true);
      expect(
        graphSnap.nodes.some((n) => n.type === 'RESOURCE' && n.label === 'finance/report'),
      ).toBe(true);

      // 5. Deleting user in Auth Emulator triggers onUserDelete Cloud Function -> logout (extension)
      await adminAuth.deleteUser(aliceUid);
      const deleteEvent = await pollUntil(async () => {
        const events = await repos.events.listEvents(projectId, { user_id: aliceRow.id });
        return events.find(
          (e) =>
            e.type === 'logout' &&
            e.source === 'extension' &&
            e.meta?.['trigger'] === 'auth.user.delete',
        );
      });
      expect(deleteEvent.meta?.['account_deleted']).toBe(true);

      // 6. Write-back off vs on against real Auth Emulator
      await adminAuth.createUser({
        uid: bobUid,
        email: `${bobUid}@demo.test`,
        password: 'demo-password-123',
      });
      const bobCred = await signInWithEmailAndPassword(
        clientAuth,
        `${bobUid}@demo.test`,
        'demo-password-123',
      );
      const bobTokenBefore = await bobCred.user.getIdToken();
      await expect(adminAuth.verifyIdToken(bobTokenBefore, true)).resolves.toMatchObject({
        uid: bobUid,
      });

      // Login as Watchtower Admin
      const adminLoginRes = await fetch(`${apiAddress}/api/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: adminEmail, password: adminPassword }),
      });
      expect(adminLoginRes.status).toBe(200);
      const cookie = extractCookieHeader(adminLoginRes.headers.get('set-cookie') ?? undefined);

      // Write-back OFF -> 403 and emulator user unchanged
      const blockedClaimRes = await fetch(`${apiAddress}/api/actions/custom-claim`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie,
          'x-project-id': projectId,
        },
        body: JSON.stringify({ user_id: bobUid, claims: { watchtower_flagged: true } }),
      });
      expect(blockedClaimRes.status).toBe(403);
      const bobBefore = await adminAuth.getUser(bobUid);
      expect(bobBefore.customClaims ?? {}).toEqual({});
      expect(bobBefore.disabled).toBe(false);

      // Enable write-back + target Firebase emulator project
      const enableRes = await fetch(`${apiAddress}/api/projects/${projectId}/settings`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json', cookie },
        body: JSON.stringify({
          ...DEFAULT_PROJECT_SETTINGS,
          writeback_enabled: true,
          writeback_firebase_project_id: 'watchtower-demo-victim',
        }),
      });
      expect(enableRes.status).toBe(200);

      // Wait >1s so JWT iat (whole seconds) is strictly before tokensValidAfterTime
      await new Promise((resolve) => setTimeout(resolve, 1100));

      const claimRes = await fetch(`${apiAddress}/api/actions/custom-claim`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie,
          'x-project-id': projectId,
        },
        body: JSON.stringify({
          user_id: bobUid,
          claims: { watchtower_flagged: true, risk_tier: 'CRITICAL' },
        }),
      });
      expect(claimRes.status).toBe(200);

      const revokeRes = await fetch(`${apiAddress}/api/actions/revoke-sessions`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie,
          'x-project-id': projectId,
        },
        body: JSON.stringify({ user_id: bobUid }),
      });
      expect(revokeRes.status).toBe(200);

      const bobAfterRevoke = await adminAuth.getUser(bobUid);
      expect(bobAfterRevoke.customClaims).toEqual({
        watchtower_flagged: true,
        risk_tier: 'CRITICAL',
      });
      expect(bobAfterRevoke.tokensValidAfterTime).toBeTruthy();
      await expect(adminAuth.verifyIdToken(bobTokenBefore, true)).rejects.toThrow(/revoked/i);

      const disableRes = await fetch(`${apiAddress}/api/actions/disable-user`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie,
          'x-project-id': projectId,
        },
        body: JSON.stringify({ user_id: bobUid, disabled: true }),
      });
      expect(disableRes.status).toBe(200);

      const bobAfterDisable = await adminAuth.getUser(bobUid);
      expect(bobAfterDisable.disabled).toBe(true);
      await expect(adminAuth.verifyIdToken(bobTokenBefore, true)).rejects.toThrow(/disabled/i);
    } finally {
      await wtClient.shutdown();
      await adminAuth.deleteUser(bobUid).catch(() => undefined);
      await adminAuth.deleteUser(aliceUid).catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 600));
      await deleteApp(clientApp);
      await deleteAdminApp(adminApp);
      await eventQueue.close();
      await apiApp.close();
      await pool.query('DELETE FROM projects WHERE id = $1', [projectId]);
      await redis.quit();
      await pool.end();
      if (fs.existsSync(runtimeConfigPath)) {
        fs.rmSync(runtimeConfigPath, { force: true });
      }
    }
  }, 45_000);
});
