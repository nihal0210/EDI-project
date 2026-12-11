import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

export interface CourseVideoCatalogItem {
  courseId: string;
  videoId: string;
  title: string;
  durationSeconds: number;
  segmentSeconds: number;
  segmentBytes: number;
}

export const DEMO_COURSE_CATALOG: readonly CourseVideoCatalogItem[] = [
  {
    courseId: 'course42',
    videoId: 'video1',
    title: 'Web Security Fundamentals',
    durationSeconds: 180,
    segmentSeconds: 10,
    segmentBytes: 64 * 1024,
  },
  {
    courseId: 'course42',
    videoId: 'video2',
    title: 'Session & Token Hardening',
    durationSeconds: 240,
    segmentSeconds: 10,
    segmentBytes: 64 * 1024,
  },
  {
    courseId: 'course99',
    videoId: 'video1',
    title: 'Detecting Automated Scraping',
    durationSeconds: 120,
    segmentSeconds: 10,
    segmentBytes: 64 * 1024,
  },
];

export type IdTokenVerifier = (idToken: string) => Promise<{ uid: string }>;

export interface ContentServerOptions {
  watchtowerUrl: string;
  watchtowerSk: string;
  verifyIdToken?: IdTokenVerifier;
  fetchFn?: typeof fetch;
  firebaseProjectId?: string;
  port?: number;
  host?: string;
}

function createFirebaseTokenVerifier(projectId: string): IdTokenVerifier {
  const existing = getApps()[0];
  const adminApp = existing ?? initializeApp({ projectId });
  const auth = getAuth(adminApp);
  return async (idToken: string) => {
    const decoded = await auth.verifyIdToken(idToken);
    const displayName =
      typeof decoded['name'] === 'string' && decoded['name'].trim().length > 0
        ? decoded['name'].trim()
        : null;
    return { uid: displayName ?? decoded.uid };
  };
}

function setCorsHeaders(res: ServerResponse): void {
  res.setHeader('access-control-allow-origin', '*');
  res.setHeader('access-control-allow-methods', 'GET, OPTIONS');
  res.setHeader(
    'access-control-allow-headers',
    'Authorization, Content-Type, X-Session-Id, X-Device-Id, X-Debug-IP',
  );
}

async function emitRestEvent(input: {
  watchtowerUrl: string;
  watchtowerSk: string;
  fetchFn: typeof fetch;
  req: IncomingMessage;
  uid: string;
  type: 'segment_request' | 'resource_access';
  resource: string;
  meta: Record<string, unknown>;
}): Promise<void> {
  const sessionIdHeader = input.req.headers['x-session-id'];
  const deviceIdHeader = input.req.headers['x-device-id'];
  const debugIpHeader = input.req.headers['x-debug-ip'];
  const userAgent =
    typeof input.req.headers['user-agent'] === 'string'
      ? input.req.headers['user-agent']
      : 'demo-content-client';

  const headers: Record<string, string> = {
    'content-type': 'application/json',
    authorization: `Bearer ${input.watchtowerSk}`,
    'user-agent': userAgent,
  };
  if (typeof debugIpHeader === 'string' && debugIpHeader.trim().length > 0) {
    headers['x-debug-ip'] = debugIpHeader.trim();
  }

  const eventPayload = {
    events: [
      {
        event_id: crypto.randomUUID(),
        type: input.type,
        timestamp: new Date().toISOString(),
        external_uid: input.uid,
        ...(typeof sessionIdHeader === 'string' && sessionIdHeader.length > 0
          ? { session_id: sessionIdHeader }
          : {}),
        ...(typeof deviceIdHeader === 'string' && deviceIdHeader.length > 0
          ? { device_id: deviceIdHeader }
          : {}),
        resource: input.resource,
        status: 'ok',
        source: 'rest',
        meta: {
          ...input.meta,
          user_agent: userAgent,
        },
      },
    ],
  };

  await input.fetchFn(`${input.watchtowerUrl.replace(/\/$/, '')}/v1/events`, {
    method: 'POST',
    headers,
    body: JSON.stringify(eventPayload),
  });
}

export async function startContentServer(options: ContentServerOptions): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const verifyToken =
    options.verifyIdToken ??
    createFirebaseTokenVerifier(options.firebaseProjectId ?? 'watchtower-demo-victim');
  const fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);

  const server = http.createServer((req, res) => {
    void (async () => {
      setCorsHeaders(res);
      if (req.method === 'OPTIONS') {
        res.statusCode = 204;
        res.end();
        return;
      }

      const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
      if (req.method === 'GET' && parsedUrl.pathname === '/catalog') {
        res.setHeader('content-type', 'application/json');
        res.statusCode = 200;
        res.end(JSON.stringify({ courses: DEMO_COURSE_CATALOG }));
        return;
      }

      const authHeader = req.headers.authorization;
      const tokenMatch = authHeader ? /^Bearer\s+(\S+)$/i.exec(authHeader.trim()) : null;
      const idToken = tokenMatch?.[1];
      if (!idToken) {
        res.statusCode = 401;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'Firebase ID token required' }));
        return;
      }

      let uid: string;
      try {
        const decoded = await verifyToken(idToken);
        uid = decoded.uid;
      } catch {
        res.statusCode = 401;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'Invalid Firebase ID token' }));
        return;
      }

      const segMatch = /^\/courses\/([^/]+)\/videos\/([^/]+)\/segments\/(\d+)$/.exec(
        parsedUrl.pathname,
      );
      if (req.method === 'GET' && segMatch) {
        const [, courseId, videoId, segStr] = segMatch;
        const segmentNumber = Number.parseInt(segStr ?? '0', 10);
        const item = DEMO_COURSE_CATALOG.find(
          (c) => c.courseId === courseId && c.videoId === videoId,
        );
        if (!item || !courseId || !videoId) {
          res.statusCode = 404;
          res.end(JSON.stringify({ error: 'Video resource not found' }));
          return;
        }

        await emitRestEvent({
          watchtowerUrl: options.watchtowerUrl,
          watchtowerSk: options.watchtowerSk,
          fetchFn,
          req,
          uid,
          type: 'segment_request',
          resource: `${courseId}/${videoId}`,
          meta: {
            segment_number: segmentNumber,
            segment_seconds: item.segmentSeconds,
            bytes: item.segmentBytes,
          },
        });

        const payload = Buffer.alloc(item.segmentBytes, segmentNumber % 255);
        res.statusCode = 200;
        res.setHeader('content-type', 'video/mp2t');
        res.setHeader('content-length', String(payload.length));
        res.end(payload);
        return;
      }

      const sensitiveMatch = /^\/files\/((?:config\/settings)|(?:finance\/report))$/.exec(
        parsedUrl.pathname,
      );
      if (req.method === 'GET' && sensitiveMatch) {
        const resourceName = sensitiveMatch[1] ?? '';
        await emitRestEvent({
          watchtowerUrl: options.watchtowerUrl,
          watchtowerSk: options.watchtowerSk,
          fetchFn,
          req,
          uid,
          type: 'resource_access',
          resource: resourceName,
          meta: { classification: 'sensitive' },
        });
        res.statusCode = 200;
        res.setHeader('content-type', 'application/json');
        res.end(
          JSON.stringify({
            resource: resourceName,
            note: 'Demo sensitive document served to authenticated user',
          }),
        );
        return;
      }

      res.statusCode = 404;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'Not found' }));
    })();
  });

  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 3100;

  await new Promise<void>((resolve) => {
    server.listen(port, host, () => {
      resolve();
    });
  });

  const address = server.address();
  const resolvedPort = address && typeof address !== 'string' ? address.port : port;

  return {
    url: `http://${host}:${String(resolvedPort)}`,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    },
  };
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  dotenv.config({ path: path.resolve(currentDir, '../.env') });

  const watchtowerUrl = process.env['WATCHTOWER_URL'] ?? 'http://localhost:3000';
  const watchtowerSk = process.env['WATCHTOWER_SK'] ?? '';
  const port = Number.parseInt(process.env['CONTENT_SERVER_PORT'] ?? '3100', 10);

  startContentServer({
    watchtowerUrl,
    watchtowerSk,
    firebaseProjectId: process.env['FIREBASE_PROJECT_ID'] ?? 'watchtower-demo-victim',
    port,
  })
    .then(({ url }) => {
      console.log(`Demo content server listening on ${url}`);
    })
    .catch((err: unknown) => {
      console.error(err);
      process.exitCode = 1;
    });
}
