import http from 'node:http';
import { createExtensionHandlers, getExtensionInfo } from './index.js';

async function runSandbox(): Promise<void> {
  const capturedPayloads: unknown[] = [];

  const mockApi = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      chunks.push(chunk);
    });
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        events?: unknown[];
      };
      capturedPayloads.push({
        authHeader: req.headers.authorization,
        events: body.events,
      });
      res.statusCode = 200;
      res.setHeader('content-type', 'application/json');
      res.end(
        JSON.stringify({
          accepted: body.events?.length ?? 0,
          duplicates: 0,
          rejected: [],
        }),
      );
    });
  });

  await new Promise<void>((resolve) => {
    mockApi.listen(0, '127.0.0.1', () => {
      resolve();
    });
  });

  const addr = mockApi.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind sandbox server');
  }
  const watchtowerUrl = `http://127.0.0.1:${String(addr.port)}`;

  try {
    const handlers = createExtensionHandlers({
      getConfig: () => ({
        watchtowerUrl,
        watchtowerSk: 'sk_sandbox_extension_key',
      }),
      verifyIdToken: () => Promise.resolve({ uid: 'alice-ext-sandbox' }),
    });

    const created = await handlers.handleUserCreate({
      uid: 'alice-ext-sandbox',
      emailVerified: true,
      metadata: { creationTime: '2026-12-10T10:00:00.000Z' },
      providerData: [{ providerId: 'password' }],
    });

    let grantResponse: unknown;
    await handlers.handleContentGrantRequest(
      {
        method: 'POST',
        headers: { authorization: 'Bearer mock-firebase-id-token' },
        body: { resource: 'finance/q4-report.pdf', event_type: 'resource_access' },
      },
      {
        status() {
          return this;
        },
        json(payload) {
          grantResponse = payload;
        },
      },
    );

    const deleted = await handlers.handleUserDelete({
      uid: 'alice-ext-sandbox',
    });

    console.log(
      JSON.stringify(
        {
          extension: getExtensionInfo(),
          created_type: created.event.type,
          deleted_type: deleted.event.type,
          grant_response: grantResponse,
          captured_count: capturedPayloads.length,
        },
        null,
        2,
      ),
    );
  } finally {
    await new Promise<void>((resolve, reject) => {
      mockApi.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }
}

runSandbox().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
