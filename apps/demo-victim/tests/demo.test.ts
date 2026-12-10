import { describe, expect, it } from 'vitest';
import { startContentServer } from '../content-server/server.js';
import { DEFAULT_DEMO_USERS } from '../src/seed.js';

describe('@watchtower/demo-victim configuration and content server', () => {
  it('defines the five required seeded users (alice, bob, carol, dave, eve)', () => {
    expect(DEFAULT_DEMO_USERS.map((u) => u.uid)).toEqual(['alice', 'bob', 'carol', 'dave', 'eve']);
    expect(DEFAULT_DEMO_USERS.every((u) => u.email.endsWith('@demo.test'))).toBe(true);
  });

  it('verifies bearer ID token, serves video segment bytes, and emits segment_request to Watchtower', async () => {
    const forwarded: Array<{
      url: string;
      auth: string | null;
      events: Array<{
        type: string;
        resource?: string;
        external_uid?: string;
        meta?: Record<string, unknown>;
      }>;
    }> = [];

    const server = await startContentServer({
      watchtowerUrl: 'http://watchtower.local',
      watchtowerSk: 'sk_demo_secret_123',
      port: 0,
      verifyIdToken: (token) => {
        if (token === 'valid-token-alice') return Promise.resolve({ uid: 'alice' });
        return Promise.reject(new Error('Invalid token'));
      },
      fetchFn: (url, init) => {
        const rawBody = typeof init?.body === 'string' ? init.body : '{}';
        const parsed = JSON.parse(rawBody) as {
          events: Array<{
            type: string;
            resource?: string;
            external_uid?: string;
            meta?: Record<string, unknown>;
          }>;
        };
        const headers = init?.headers as Record<string, string> | undefined;
        forwarded.push({
          url: typeof url === 'string' ? url : url instanceof URL ? url.href : url.url,
          auth: headers?.['authorization'] ?? null,
          events: parsed.events,
        });
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    try {
      const unauth = await fetch(`${server.url}/courses/course42/videos/video1/segments/1`);
      expect(unauth.status).toBe(401);

      const ok = await fetch(`${server.url}/courses/course42/videos/video1/segments/1`, {
        headers: {
          authorization: 'Bearer valid-token-alice',
          'x-session-id': 'sess-demo-1',
          'x-device-id': 'dev-demo-1',
        },
      });
      expect(ok.status).toBe(200);
      const buf = await ok.arrayBuffer();
      expect(buf.byteLength).toBe(64 * 1024);

      expect(forwarded).toHaveLength(1);
      expect(forwarded[0]?.url).toBe('http://watchtower.local/v1/events');
      expect(forwarded[0]?.auth).toBe('Bearer sk_demo_secret_123');
      expect(forwarded[0]?.events[0]?.type).toBe('segment_request');
      expect(forwarded[0]?.events[0]?.resource).toBe('course42/video1');
      expect(forwarded[0]?.events[0]?.meta?.['segment_seconds']).toBe(10);
    } finally {
      await server.close();
    }
  });
});
