import { IDBFactory } from 'fake-indexeddb';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  hashIdentifier,
  IndexedDbQueueStore,
  InMemoryKeyValueStorage,
  InMemoryQueueStore,
  WatchtowerClient,
  type FirebaseAuthLike,
  type FirebaseUserLike,
} from '../src/index.js';

describe('@watchtower/sdk unit tests', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('batches at 20 events and flushes automatically', async () => {
    const requests: Array<{ events: Array<{ event_id: string; type: string }> }> = [];
    const client = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_batch',
      batchSize: 20,
      flushIntervalMs: 0,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      fetchFn: (_url, init) => {
        if (typeof init?.body === 'string') {
          requests.push(
            JSON.parse(init.body) as { events: Array<{ event_id: string; type: string }> },
          );
        }
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 20, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    client.identify('alice');
    for (let i = 0; i < 19; i += 1) {
      client.track('resource_access', { resource: `doc/${String(i)}` });
    }
    await Promise.resolve();
    expect(requests).toHaveLength(0);

    client.track('resource_access', { resource: 'doc/19' });
    await vi.waitFor(() => {
      expect(requests).toHaveLength(1);
    });
    expect(requests[0]?.events).toHaveLength(20);
    await client.shutdown();
  });

  it('flushes on the 3-second interval timer', async () => {
    vi.useFakeTimers();
    const requests: unknown[] = [];

    const client = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_timer',
      batchSize: 20,
      flushIntervalMs: 3000,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      fetchFn: (_url, init) => {
        if (typeof init?.body === 'string') {
          requests.push(JSON.parse(init.body));
        }
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    client.identify('alice');
    client.track('login_success', { status: 'ok' });
    expect(requests).toHaveLength(0);

    await vi.advanceTimersByTimeAsync(3000);
    expect(requests).toHaveLength(1);
    await client.shutdown();
  });

  it('retries with exponential backoff when the server returns 500', async () => {
    let attempts = 0;
    const delays: number[] = [];

    const client = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_retry',
      flushIntervalMs: 0,
      maxRetries: 3,
      baseRetryDelayMs: 100,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      sleepFn: (ms) => {
        delays.push(ms);
        return Promise.resolve();
      },
      fetchFn: () => {
        attempts += 1;
        if (attempts < 3) {
          return Promise.resolve(new Response('Internal Error', { status: 500 }));
        }
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    client.identify('bob');
    client.track('login_success', { status: 'ok' });
    const summary = await client.flush();

    expect(attempts).toBe(3);
    expect(delays).toEqual([100, 200]);
    expect(summary).toEqual({ sent: 1, queued: 0, dropped: 0 });
    await client.shutdown();
  });

  it('persists offline events in IndexedDB and flushes when the network returns', async () => {
    const fakeIdb = new IDBFactory();
    let networkOnline = false;
    const delivered: string[] = [];

    const makeClient = () =>
      new WatchtowerClient({
        apiUrl: 'http://localhost:3000',
        apiKey: 'pk_test_idb',
        flushIntervalMs: 0,
        maxRetries: 1,
        baseRetryDelayMs: 1,
        sleepFn: () => Promise.resolve(),
        localStorage: new InMemoryKeyValueStorage(),
        sessionStorage: new InMemoryKeyValueStorage(),
        offlineQueue: new IndexedDbQueueStore(fakeIdb),
        fetchFn: (_url, init) => {
          if (!networkOnline) {
            return Promise.reject(new TypeError('Failed to fetch'));
          }
          if (typeof init?.body === 'string') {
            const parsed = JSON.parse(init.body) as {
              events: Array<{ event_id: string }>;
            };
            for (const ev of parsed.events) {
              delivered.push(ev.event_id);
            }
          }
          return Promise.resolve(
            new Response(JSON.stringify({ accepted: 2, duplicates: 0, rejected: [] }), {
              status: 200,
            }),
          );
        },
      });

    const client1 = makeClient();
    client1.identify('carol');
    client1.track('login_success', { status: 'ok' });
    client1.track('resource_access', { resource: 'course1/lesson1' });

    const offlineSummary = await client1.flush();
    expect(offlineSummary.sent).toBe(0);
    expect(offlineSummary.queued).toBe(2);
    await client1.shutdown();

    // Simulate network recovery in a fresh client sharing the same IndexedDB
    networkOnline = true;
    const client2 = makeClient();
    const onlineSummary = await client2.flush();
    expect(onlineSummary.sent).toBe(2);
    expect(onlineSummary.queued).toBe(0);
    expect(delivered).toHaveLength(2);
    await client2.shutdown();
  });

  it('never throws into the host app even when the server is unreachable or errors', async () => {
    const client = new WatchtowerClient({
      apiUrl: 'http://127.0.0.1:59999',
      apiKey: 'pk_test_nothrow',
      flushIntervalMs: 0,
      maxRetries: 1,
      baseRetryDelayMs: 1,
      sleepFn: () => Promise.resolve(),
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      fetchFn: () => Promise.reject(new Error('ECONNREFUSED')),
    });

    expect(() => {
      client.identify('dave');
      client.track('login_success', { status: 'ok' });
      client.heartbeat('course/vid1');
      client.trackContent('course/vid1', 'play');
      client.trackContent('course/vid1', 'stop');
    }).not.toThrow();

    await expect(client.flush()).resolves.toEqual({ sent: 0, queued: 4, dropped: 0 });
    await expect(client.shutdown()).resolves.toBeUndefined();
  });

  it('payload scan: never sends passwords, tokens, card numbers, or full emails, and sends only error_code + identifier_hash on login failure', async () => {
    const rawBodies: string[] = [];
    const client = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_privacy',
      flushIntervalMs: 0,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      fetchFn: (_url, init) => {
        if (typeof init?.body === 'string') {
          rawBodies.push(init.body);
        }
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 2, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    await expect(
      client.wrapFirebaseSignIn(
        () =>
          Promise.reject(
            Object.assign(new Error('Wrong password'), { code: 'auth/wrong-password' }),
          ),
        'Alice@Demo.Test',
        'SuperSecretPassword123!',
      ),
    ).rejects.toThrow('Wrong password');

    client.identify('uid-123');
    client.track('resource_access', {
      resource: 'course42/video1',
      meta: {
        password: 'LeakedPassword!',
        idToken: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1aWQifQ.signature',
        accessToken: 'secret-access-token',
        cardNumber: '4111111111111111',
        userEmail: 'bob@demo.test',
        note: 'contact carol@demo.test with eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig',
        segment: 4,
      },
    });
    await client.flush();

    const fullWirePayload = rawBodies.join('\n');
    expect(fullWirePayload).not.toContain('SuperSecretPassword123!');
    expect(fullWirePayload).not.toContain('LeakedPassword!');
    expect(fullWirePayload).not.toContain('Alice@Demo.Test');
    expect(fullWirePayload).not.toContain('alice@demo.test');
    expect(fullWirePayload).not.toContain('bob@demo.test');
    expect(fullWirePayload).not.toContain('carol@demo.test');
    expect(fullWirePayload).not.toContain('eyJhbGci');
    expect(fullWirePayload).not.toContain('secret-access-token');
    expect(fullWirePayload).not.toContain('4111111111111111');
    expect(fullWirePayload).not.toContain('"password"');
    expect(fullWirePayload).not.toContain('"idToken"');
    expect(fullWirePayload).not.toContain('"accessToken"');
    expect(fullWirePayload).not.toContain('"cardNumber"');
    expect(fullWirePayload).not.toContain('"userEmail"');

    const expectedHash = await hashIdentifier('alice@demo.test');
    expect(expectedHash).toMatch(/^[0-9a-f]{16}$/);

    const firstBody = JSON.parse(rawBodies[0] ?? '{}') as {
      events: Array<{
        type: string;
        error_code?: string;
        meta?: Record<string, unknown>;
      }>;
    };
    const failedEvent = firstBody.events.find((e) => e.type === 'login_failed');
    expect(failedEvent?.error_code).toBe('auth/wrong-password');
    expect(failedEvent?.meta?.['identifier_hash']).toBe(expectedHash);

    await client.shutdown();
  });

  it('auto-captures Firebase Auth login_success and logout with persisted device_id and per-tab session_id', async () => {
    const localStore = new InMemoryKeyValueStorage();
    const sessionStore1 = new InMemoryKeyValueStorage();
    const sessionStore2 = new InMemoryKeyValueStorage();

    const listenerRef: { current: ((user: FirebaseUserLike | null) => void) | null } = {
      current: null,
    };
    const fakeAuth: FirebaseAuthLike = {
      currentUser: null,
      onAuthStateChanged(cb) {
        listenerRef.current = cb;
        return () => {
          listenerRef.current = null;
        };
      },
    };

    const captured: Array<{
      type: string;
      external_uid?: string;
      device_id: string;
      session_id: string;
    }> = [];

    const client1 = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_auth',
      flushIntervalMs: 0,
      localStorage: localStore,
      sessionStorage: sessionStore1,
      offlineQueue: new InMemoryQueueStore(),
      firebaseAuth: fakeAuth,
      fetchFn: (_url, init) => {
        if (typeof init?.body === 'string') {
          const parsed = JSON.parse(init.body) as {
            events: typeof captured;
          };
          captured.push(...parsed.events);
        }
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    listenerRef.current?.({ uid: 'firebase-uid-1' });
    listenerRef.current?.(null);
    await client1.flush();

    expect(captured.map((e) => e.type)).toEqual(['login_success', 'logout']);
    expect(captured[0]?.external_uid).toBe('firebase-uid-1');
    expect(captured[1]?.external_uid).toBe('firebase-uid-1');
    expect(captured[0]?.device_id).toBe(client1.deviceId);
    expect(captured[0]?.session_id).toBe(client1.sessionId);

    const client2 = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_auth',
      flushIntervalMs: 0,
      localStorage: localStore,
      sessionStorage: sessionStore2,
      offlineQueue: new InMemoryQueueStore(),
    });
    expect(client2.deviceId).toBe(client1.deviceId);
    expect(client2.sessionId).not.toBe(client1.sessionId);

    await client1.shutdown();
    await client2.shutdown();
  });

  it('sends 30-second heartbeats only while content plays and tab is visible, and supports device registration', async () => {
    vi.useFakeTimers();
    let visible = true;
    const eventsSent: Array<{ type: string; resource?: string; device_id: string }> = [];

    const client = new WatchtowerClient({
      apiUrl: 'http://localhost:3000',
      apiKey: 'pk_test_hb',
      flushIntervalMs: 0,
      heartbeatIntervalMs: 30_000,
      isVisibleFn: () => visible,
      localStorage: new InMemoryKeyValueStorage(),
      sessionStorage: new InMemoryKeyValueStorage(),
      offlineQueue: new InMemoryQueueStore(),
      fetchFn: (_url, init) => {
        if (typeof init?.body === 'string') {
          const parsed = JSON.parse(init.body) as { events: typeof eventsSent };
          eventsSent.push(...parsed.events);
        }
        return Promise.resolve(
          new Response(JSON.stringify({ accepted: 1, duplicates: 0, rejected: [] }), {
            status: 200,
          }),
        );
      },
    });

    client.identify('alice-hb');
    client.registerDevice({ platform: 'web' });
    client.trackContent('course1/vid1', 'play', { position: 0 });

    await vi.advanceTimersByTimeAsync(30_000);
    await vi.advanceTimersByTimeAsync(30_000);

    // Tab becomes hidden -> next heartbeat tick is suppressed
    visible = false;
    await vi.advanceTimersByTimeAsync(30_000);

    // Stop playback
    client.trackContent('course1/vid1', 'stop', { position: 62 });
    await vi.advanceTimersByTimeAsync(30_000);

    await client.flush();
    expect(eventsSent.map((e) => e.type)).toEqual([
      'device_registered',
      'content_play',
      'heartbeat',
      'heartbeat',
      'content_stop',
    ]);
    expect(eventsSent[2]?.resource).toBe('course1/vid1');
    await client.shutdown();
  });
});
