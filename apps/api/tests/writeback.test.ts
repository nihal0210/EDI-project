import { describe, expect, it } from 'vitest';
import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import {
  buildApp,
  createInMemoryRepositories,
  ensureDefaultAdminUser,
  FixtureResolver,
  GraphService,
  InMemoryRateLimiter,
  InMemoryWritebackAdapter,
  parseEncryptionKey,
  type HealthChecker,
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

function extractCookieHeader(setCookie: string | string[] | undefined): string {
  const arr = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  const session = arr.find((c) => c.startsWith('watchtower_session='));
  return session ? (session.split(';')[0] ?? '') : '';
}

const SAMPLE_SERVICE_ACCOUNT = {
  type: 'service_account',
  project_id: 'watchtower-demo-victim',
  private_key_id: 'key-1',
  private_key:
    '-----BEGIN PRIVATE KEY-----\nTEST_PRIVATE_KEY_MATERIAL\n-----END PRIVATE KEY-----\n',
  client_email: 'firebase-adminsdk@watchtower-demo-victim.iam.gserviceaccount.com',
  client_id: '1234567890',
};

describe('Phase 12: Optional Firebase write-back (unit / isolated)', () => {
  it('blocks write-back when disabled or unconfigured, encrypts credentials, and applies claims/revocation/disable when enabled', async () => {
    const repos = createInMemoryRepositories();
    const fixedNow = new Date('2026-12-10T12:00:00.000Z');
    const writebackAdapter = new InMemoryWritebackAdapter({
      requireCredentials: true,
      nowFn: () => fixedNow,
    });
    writebackAdapter.seedUser('alice', { customClaims: { role: 'student' } });

    const seeded = await ensureDefaultAdminUser({
      repos,
      encryptionKey: TEST_ENC_KEY,
      email: 'wb-admin@watchtower.test',
      password: 'StrongPassword!123',
      projectName: 'Writeback Unit Project',
    });
    const projectId = seeded.project.id;

    const app = buildApp({
      repos,
      geoResolver: new FixtureResolver(),
      rateLimiter: new InMemoryRateLimiter(),
      healthChecker: createHealthOk(),
      encryptionKey: TEST_ENC_KEY,
      jwtSecret: 'test-wb-jwt',
      nodeEnv: 'test',
      graphService: new GraphService(repos),
      writebackAdapter,
      nowFn: () => fixedNow,
    });

    try {
      const loginRes = await app.inject({
        method: 'POST',
        url: '/api/auth/login',
        payload: { email: 'wb-admin@watchtower.test', password: 'StrongPassword!123' },
      });
      expect(loginRes.statusCode).toBe(200);
      const cookie = extractCookieHeader(loginRes.headers['set-cookie']);

      // 1. With writeback_enabled=false, all endpoints return 403 and change nothing
      for (const [url, payload] of [
        ['/api/actions/revoke-sessions', { user_id: 'alice' }],
        ['/api/actions/custom-claim', { user_id: 'alice', claims: { watchtower_flagged: true } }],
        ['/api/actions/disable-user', { user_id: 'alice' }],
      ] as const) {
        const res = await app.inject({
          method: 'POST',
          url,
          headers: { cookie, 'x-project-id': projectId },
          payload,
        });
        expect(res.statusCode).toBe(403);
        expect(res.json<{ error: string }>().error).toMatch(/disabled/i);
      }

      expect(writebackAdapter.getUser('alice')).toEqual({
        disabled: false,
        customClaims: { role: 'student' },
        tokensValidAfterTime: null,
        revokeCount: 0,
      });

      // 2. Enable writeback_enabled=true WITHOUT credentials -> returns 400 clear error & changes nothing
      const enableRes = await app.inject({
        method: 'PUT',
        url: `/api/projects/${projectId}/settings`,
        headers: { cookie },
        payload: { ...DEFAULT_PROJECT_SETTINGS, writeback_enabled: true },
      });
      expect(enableRes.statusCode).toBe(200);

      const unconfiguredRes = await app.inject({
        method: 'POST',
        url: '/api/actions/revoke-sessions',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice' },
      });
      expect(unconfiguredRes.statusCode).toBe(400);
      expect(unconfiguredRes.json<{ error: string }>().error).toMatch(/credentials/i);
      expect(writebackAdapter.getUser('alice')?.revokeCount).toBe(0);

      // 3. Invalid service account JSON rejected with 400
      const badSaRes = await app.inject({
        method: 'PUT',
        url: `/api/projects/${projectId}/writeback-credentials`,
        headers: { cookie },
        payload: { service_account_json: '{"project_id":"only-one-field"}' },
      });
      expect(badSaRes.statusCode).toBe(400);

      // 4. Upload valid service account JSON -> encrypted at rest, never returned in response
      const saveCredsRes = await app.inject({
        method: 'PUT',
        url: `/api/projects/${projectId}/writeback-credentials`,
        headers: { cookie },
        payload: { service_account_json: JSON.stringify(SAMPLE_SERVICE_ACCOUNT) },
      });
      expect(saveCredsRes.statusCode).toBe(200);
      expect(saveCredsRes.body).not.toContain('TEST_PRIVATE_KEY_MATERIAL');
      const statusBody = saveCredsRes.json<{
        writeback_enabled: boolean;
        credentials_status: { configured: boolean; mode: string; firebase_project_id: string };
      }>();
      expect(statusBody.writeback_enabled).toBe(true);
      expect(statusBody.credentials_status.configured).toBe(true);
      expect(statusBody.credentials_status.mode).toBe('project_credentials');
      expect(statusBody.credentials_status.firebase_project_id).toBe('watchtower-demo-victim');

      const storedProject = await repos.projects.getProjectById(projectId);
      expect(storedProject?.firebase_credentials_encrypted).toBeTruthy();
      expect(storedProject?.firebase_credentials_encrypted).not.toContain(
        'TEST_PRIVATE_KEY_MATERIAL',
      );

      // 5. Reserved claim key rejected
      const reservedRes = await app.inject({
        method: 'POST',
        url: '/api/actions/custom-claim',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice', claims: { firebase: 'forbidden' } },
      });
      expect(reservedRes.statusCode).toBe(400);

      // 6. Set custom claim, revoke sessions, and disable user all succeed
      const claimRes = await app.inject({
        method: 'POST',
        url: '/api/actions/custom-claim',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice', claims: { watchtower_flagged: true, risk_tier: 'CRITICAL' } },
      });
      expect(claimRes.statusCode).toBe(200);
      expect(writebackAdapter.getUser('alice')?.customClaims).toEqual({
        role: 'student',
        watchtower_flagged: true,
        risk_tier: 'CRITICAL',
      });

      const revokeRes = await app.inject({
        method: 'POST',
        url: '/api/actions/revoke-sessions',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice' },
      });
      expect(revokeRes.statusCode).toBe(200);
      expect(writebackAdapter.getUser('alice')?.revokeCount).toBe(1);
      expect(writebackAdapter.getUser('alice')?.tokensValidAfterTime).toBe(fixedNow.toISOString());

      const disableRes = await app.inject({
        method: 'POST',
        url: '/api/actions/disable-user',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice', disabled: true },
      });
      expect(disableRes.statusCode).toBe(200);
      expect(writebackAdapter.getUser('alice')?.disabled).toBe(true);

      // Unknown Firebase user returns 404
      const missingRes = await app.inject({
        method: 'POST',
        url: '/api/actions/revoke-sessions',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'missing-uid' },
      });
      expect(missingRes.statusCode).toBe(404);

      // 7. Clearing credentials restores unconfigured error
      const clearRes = await app.inject({
        method: 'DELETE',
        url: `/api/projects/${projectId}/writeback-credentials`,
        headers: { cookie },
      });
      expect(clearRes.statusCode).toBe(200);
      const afterClearRes = await app.inject({
        method: 'POST',
        url: '/api/actions/custom-claim',
        headers: { cookie, 'x-project-id': projectId },
        payload: { user_id: 'alice' },
      });
      expect(afterClearRes.statusCode).toBe(400);

      // Audit logs captured actions without private key
      const audits = await repos.projects.listAuditLogs(projectId);
      const actions = audits.map((a) => a.action);
      expect(actions).toContain('writeback.credentials_updated');
      expect(actions).toContain('writeback.custom_claim');
      expect(actions).toContain('writeback.revoke_sessions');
      expect(actions).toContain('writeback.disable_user');
      expect(actions).toContain('writeback.credentials_cleared');
      expect(JSON.stringify(audits)).not.toContain('TEST_PRIVATE_KEY_MATERIAL');
    } finally {
      await app.close();
    }
  });
});
