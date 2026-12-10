import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import * as functions from 'firebase-functions/v1';
import { DEFAULT_SENSITIVE_GRANT_PREFIXES, WatchtowerExtensionForwarder } from './forwarder.js';
import type {
  ContentGrantInput,
  ExtensionConfig,
  FirebaseAuthUserLike,
  FirebaseTokenVerifier,
} from './types.js';

interface EmulatorRuntimeConfigFile {
  watchtowerUrl?: string;
  watchtowerSk?: string;
  firebaseProjectId?: string;
}

export function loadExtensionConfigFromEnv(): ExtensionConfig {
  let watchtowerUrl = process.env['WATCHTOWER_URL'] ?? '';
  let watchtowerSk = process.env['WATCHTOWER_SK'] ?? '';

  // In the Firebase Functions Emulator, tests may pass ephemeral server settings via JSON file.
  const runtimeFile =
    process.env['WATCHTOWER_EXT_CONFIG_FILE'] ??
    path.join(os.tmpdir(), 'watchtower-ext-emulator-config.json');
  if (process.env['FUNCTIONS_EMULATOR'] === 'true' && fs.existsSync(runtimeFile)) {
    const parsed = JSON.parse(fs.readFileSync(runtimeFile, 'utf8')) as EmulatorRuntimeConfigFile;
    if (parsed.watchtowerUrl) watchtowerUrl = parsed.watchtowerUrl;
    if (parsed.watchtowerSk) watchtowerSk = parsed.watchtowerSk;
  }

  const rawPrefixes = process.env['SENSITIVE_GRANT_PREFIXES'];
  const sensitivePrefixes = rawPrefixes
    ? rawPrefixes
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0)
    : DEFAULT_SENSITIVE_GRANT_PREFIXES;

  return {
    watchtowerUrl,
    watchtowerSk,
    sensitivePrefixes,
  };
}

function defaultVerifyIdToken(idToken: string): Promise<{ uid: string }> {
  const existing = getApps().find((a) => a.name === 'watchtower-ext');
  const projectId =
    process.env['GCLOUD_PROJECT'] ?? process.env['FIREBASE_PROJECT_ID'] ?? 'watchtower-demo-victim';
  const app = existing ?? initializeApp({ projectId }, 'watchtower-ext');
  return getAuth(app)
    .verifyIdToken(idToken)
    .then((decoded) => ({ uid: decoded.uid }));
}

export interface ExtensionHandlersDeps {
  getConfig?: () => ExtensionConfig;
  verifyIdToken?: FirebaseTokenVerifier;
  fetchFn?: typeof fetch;
  nowFn?: () => Date;
}

export interface ContentGrantHttpRequest {
  method?: string;
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
}

export interface ContentGrantHttpResponse {
  status: (code: number) => ContentGrantHttpResponse;
  json: (payload: unknown) => void;
}

export function createExtensionHandlers(deps: ExtensionHandlersDeps = {}) {
  const getConfig = deps.getConfig ?? loadExtensionConfigFromEnv;
  const verifyIdToken = deps.verifyIdToken ?? defaultVerifyIdToken;

  const createForwarder = () =>
    new WatchtowerExtensionForwarder({
      config: getConfig(),
      fetchFn: deps.fetchFn,
      nowFn: deps.nowFn,
    });

  return {
    handleUserCreate: async (user: FirebaseAuthUserLike) => {
      const forwarder = createForwarder();
      return forwarder.forwardUserCreated(user);
    },

    handleUserDelete: async (user: FirebaseAuthUserLike) => {
      const forwarder = createForwarder();
      return forwarder.forwardUserDeleted(user);
    },

    handleContentGrantRequest: async (
      req: ContentGrantHttpRequest,
      res: ContentGrantHttpResponse,
    ) => {
      if ((req.method ?? 'GET').toUpperCase() !== 'POST') {
        res.status(405).json({ error: 'Method not allowed; use POST' });
        return;
      }

      const rawAuth = req.headers['authorization'];
      const authHeader = Array.isArray(rawAuth) ? rawAuth[0] : rawAuth;
      const match = authHeader ? /^Bearer\s+(\S+)$/i.exec(authHeader.trim()) : null;
      const idToken = match?.[1];
      if (!idToken) {
        res.status(401).json({ error: 'Firebase ID token required in Authorization header' });
        return;
      }

      let uid: string;
      try {
        const verified = await verifyIdToken(idToken);
        uid = verified.uid;
      } catch {
        res.status(401).json({ error: 'Invalid Firebase ID token' });
        return;
      }

      const body =
        typeof req.body === 'object' && req.body !== null
          ? (req.body as Record<string, unknown>)
          : {};
      const resource = typeof body['resource'] === 'string' ? body['resource'].trim() : '';
      if (!resource) {
        res.status(400).json({ error: 'resource is required' });
        return;
      }

      const eventType =
        body['event_type'] === 'content_play' ? 'content_play' : ('resource_access' as const);
      const grantId =
        typeof body['grant_id'] === 'string' && body['grant_id'].trim().length > 0
          ? body['grant_id'].trim()
          : crypto.randomUUID();
      const expiresInSeconds =
        typeof body['expires_in_seconds'] === 'number' &&
        Number.isFinite(body['expires_in_seconds'])
          ? body['expires_in_seconds']
          : 300;
      const grantStatus = body['status'] === 'denied' ? 'denied' : 'ok';

      const grantInput: ContentGrantInput = {
        uid,
        resource,
        eventType,
        grantId,
        status: grantStatus,
        expiresInSeconds,
      };

      const forwarder = createForwarder();
      const forwarded = await forwarder.forwardContentGrant(grantInput);

      res.status(200).json({
        ok: true,
        uid,
        grant_id: grantId,
        resource,
        expires_in_seconds: expiresInSeconds,
        forwarded: {
          accepted: forwarded.accepted,
          duplicates: forwarded.duplicates,
          rejected: forwarded.rejected,
          event_id: forwarded.event.event_id,
          type: forwarded.event.type,
        },
      });
    },
  };
}

const runtimeHandlers = createExtensionHandlers();

export const onUserCreate = functions.auth.user().onCreate(async (user) => {
  await runtimeHandlers.handleUserCreate({
    uid: user.uid,
    emailVerified: user.emailVerified,
    disabled: user.disabled,
    metadata: {
      creationTime: user.metadata.creationTime,
      lastSignInTime: user.metadata.lastSignInTime,
    },
    providerData: user.providerData.map((p) => ({ providerId: p.providerId })),
  });
});

export const onUserDelete = functions.auth.user().onDelete(async (user) => {
  await runtimeHandlers.handleUserDelete({
    uid: user.uid,
    emailVerified: user.emailVerified,
    disabled: user.disabled,
    metadata: {
      creationTime: user.metadata.creationTime,
      lastSignInTime: user.metadata.lastSignInTime,
    },
    providerData: user.providerData.map((p) => ({ providerId: p.providerId })),
  });
});

export const issueContentGrant = functions.https.onRequest(async (req, res) => {
  const responseAdapter: ContentGrantHttpResponse = {
    status(code: number) {
      res.status(code);
      return this;
    },
    json(payload: unknown) {
      res.json(payload);
    },
  };
  await runtimeHandlers.handleContentGrantRequest(
    {
      method: req.method,
      headers: req.headers,
      body: req.body,
    },
    responseAdapter,
  );
});
