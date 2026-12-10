import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  buildContentGrantEvent,
  buildUserCreatedEvent,
  buildUserDeletedEvent,
  createExtensionHandlers,
  WatchtowerExtensionForwarder,
} from '../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

describe('@watchtower/firebase-ext', () => {
  it('ships a valid extension.yaml manifest with sk_ key and auth/content-grant functions', () => {
    const yamlPath = path.resolve(currentDir, '../extension.yaml');
    const raw = fs.readFileSync(yamlPath, 'utf8');
    expect(raw).toContain('name: watchtower-firebase-ext');
    expect(raw).toContain('specVersion: v1beta');
    expect(raw).toContain('param: WATCHTOWER_URL');
    expect(raw).toContain('param: WATCHTOWER_SK');
    expect(raw).toContain('type: secret');
    expect(raw).toContain('name: onUserCreate');
    expect(raw).toContain('providers/firebase.auth/eventTypes/user.create');
    expect(raw).toContain('name: onUserDelete');
    expect(raw).toContain('providers/firebase.auth/eventTypes/user.delete');
    expect(raw).toContain('name: issueContentGrant');
    expect(raw).toContain('httpsTrigger:');
  });

  it('builds deterministic schema-valid events without leaking email, password, or tokens', () => {
    const fixedNow = new Date('2026-12-10T10:00:00.000Z');
    const userPayload = {
      uid: 'uid-alice-123',
      email: 'alice@secret.test',
      passwordHash: 'secret-hash',
      emailVerified: true,
      metadata: { creationTime: '2026-12-10T09:59:00.000Z' },
      providerData: [{ providerId: 'password' }],
    };

    const createdA = buildUserCreatedEvent(userPayload, fixedNow);
    const createdB = buildUserCreatedEvent(userPayload, fixedNow);
    expect(createdA.event_id).toBe(createdB.event_id);
    expect(createdA.type).toBe('signup');
    expect(createdA.source).toBe('extension');
    expect(createdA.external_uid).toBe('uid-alice-123');
    expect(JSON.stringify(createdA)).not.toContain('alice@secret.test');
    expect(JSON.stringify(createdA)).not.toContain('secret-hash');

    const deleted = buildUserDeletedEvent(userPayload, fixedNow);
    expect(deleted.type).toBe('logout');
    expect(deleted.source).toBe('extension');
    expect(deleted.meta?.['trigger']).toBe('auth.user.delete');
    expect(deleted.meta?.['account_deleted']).toBe(true);

    const sensitiveGrant = buildContentGrantEvent(
      { uid: 'uid-alice-123', resource: 'finance/report', grantId: 'grant-1' },
      fixedNow,
    );
    expect(sensitiveGrant.type).toBe('resource_access');
    expect(sensitiveGrant.source).toBe('extension');
    expect(sensitiveGrant.meta?.['sensitive']).toBe(true);
    expect(sensitiveGrant.meta?.['grant_id']).toBe('grant-1');

    const normalGrant = buildContentGrantEvent(
      {
        uid: 'uid-alice-123',
        resource: 'course42/video1',
        eventType: 'content_play',
        grantId: 'grant-2',
      },
      fixedNow,
    );
    expect(normalGrant.type).toBe('content_play');
    expect(normalGrant.meta?.['sensitive']).toBe(false);
  });

  it('requires sk_ key and sends Bearer authorization to /v1/events', async () => {
    expect(
      () =>
        new WatchtowerExtensionForwarder({
          config: { watchtowerUrl: 'http://localhost:3000', watchtowerSk: 'pk_not_allowed' },
        }),
    ).toThrow(/sk_/);

    const requests: Array<{ url: string; auth: string | null; body: unknown }> = [];
    const mockFetch: typeof fetch = (input, init) => {
      const headers = new Headers(init?.headers);
      requests.push({
        url:
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url,
        auth: headers.get('authorization'),
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
      });
      return Promise.resolve(
        new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      );
    };

    const forwarder = new WatchtowerExtensionForwarder({
      config: { watchtowerUrl: 'http://127.0.0.1:3000/', watchtowerSk: 'sk_test_123' },
      fetchFn: mockFetch,
      nowFn: () => new Date('2026-12-10T10:00:00.000Z'),
    });

    const result = await forwarder.forwardUserCreated({ uid: 'bob-ext' });
    expect(result.accepted).toBe(1);
    expect(requests).toHaveLength(1);
    expect(requests[0]?.url).toBe('http://127.0.0.1:3000/v1/events');
    expect(requests[0]?.auth).toBe('Bearer sk_test_123');
  });

  it('validates ID token and payload in issueContentGrant HTTP handler', async () => {
    const sentEvents: unknown[] = [];
    const handlers = createExtensionHandlers({
      getConfig: () => ({
        watchtowerUrl: 'http://127.0.0.1:3000',
        watchtowerSk: 'sk_test_handler',
      }),
      verifyIdToken: (token) => {
        if (token === 'valid-token') return Promise.resolve({ uid: 'carol' });
        return Promise.reject(new Error('invalid token'));
      },
      fetchFn: (_url, init) => {
        const parsed = JSON.parse(typeof init?.body === 'string' ? init.body : '{}') as {
          events: unknown[];
        };
        sentEvents.push(...parsed.events);
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
      nowFn: () => new Date('2026-12-10T10:05:00.000Z'),
    });

    const invokeHttp = async (req: {
      method?: string;
      headers: Record<string, string | undefined>;
      body?: unknown;
    }) => {
      let statusCode = 0;
      let jsonBody: unknown = null;
      await handlers.handleContentGrantRequest(req, {
        status(code) {
          statusCode = code;
          return this;
        },
        json(payload) {
          jsonBody = payload;
        },
      });
      return { statusCode, jsonBody };
    };

    expect((await invokeHttp({ method: 'GET', headers: {} })).statusCode).toBe(405);
    expect((await invokeHttp({ method: 'POST', headers: {} })).statusCode).toBe(401);
    expect(
      (
        await invokeHttp({
          method: 'POST',
          headers: { authorization: 'Bearer bad-token' },
          body: { resource: 'course42/video1' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await invokeHttp({
          method: 'POST',
          headers: { authorization: 'Bearer valid-token' },
          body: {},
        })
      ).statusCode,
    ).toBe(400);

    const okRes = await invokeHttp({
      method: 'POST',
      headers: { authorization: 'Bearer valid-token' },
      body: { resource: 'config/settings', event_type: 'resource_access', grant_id: 'g-99' },
    });
    expect(okRes.statusCode).toBe(200);
    expect(sentEvents).toHaveLength(1);
    expect((okRes.jsonBody as { uid: string }).uid).toBe('carol');
  });
});
