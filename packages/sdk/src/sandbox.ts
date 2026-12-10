import { InMemoryKeyValueStorage, InMemoryQueueStore, WatchtowerClient } from './index.js';

async function main(): Promise<void> {
  const postedBatches: unknown[] = [];
  const client = new WatchtowerClient({
    apiUrl: 'http://localhost:3000',
    apiKey: 'pk_sandbox_demo',
    flushIntervalMs: 0,
    localStorage: new InMemoryKeyValueStorage(),
    sessionStorage: new InMemoryKeyValueStorage(),
    offlineQueue: new InMemoryQueueStore(),
    fetchFn: (_url, init) => {
      if (typeof init?.body === 'string') {
        postedBatches.push(JSON.parse(init.body));
      }
      return Promise.resolve(
        new Response(JSON.stringify({ accepted: 2, duplicates: 0, rejected: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      );
    },
  });

  client.identify('sandbox-alice');
  client.track('login_success', { status: 'ok' });
  await client.recordLoginFailure('auth/wrong-password', 'Alice@Demo.Test');
  const summary = await client.flush();
  await client.shutdown();

  console.log(
    JSON.stringify(
      {
        deviceId: client.deviceId,
        sessionId: client.sessionId,
        flushSummary: summary,
        postedBatches,
      },
      null,
      2,
    ),
  );
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
