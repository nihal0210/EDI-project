import crypto from 'node:crypto';
import fs from 'node:fs';
import { cert, getApps, initializeApp, type App } from 'firebase-admin/app';
import { getAuth, type Auth } from 'firebase-admin/auth';
import { z } from 'zod';
import { decryptSecret } from '../crypto/secrets.js';
import type { ProjectRow } from '../db/types.js';

export const FirebaseServiceAccountSchema = z.object({
  type: z.string().optional(),
  project_id: z.string().min(1),
  private_key_id: z.string().optional(),
  private_key: z.string().min(1),
  client_email: z.email(),
  client_id: z.string().optional(),
});

export type FirebaseServiceAccount = z.infer<typeof FirebaseServiceAccountSchema>;

export const RESERVED_CUSTOM_CLAIM_KEYS = new Set([
  'acr',
  'amr',
  'at_hash',
  'aud',
  'auth_time',
  'azp',
  'cnf',
  'c_hash',
  'exp',
  'firebase',
  'iat',
  'iss',
  'jti',
  'nbf',
  'nonce',
  'sub',
]);

export interface WritebackTarget {
  projectId: string;
  externalUid: string;
  firebaseProjectId?: string | null;
  encryptedCredentials?: string | null;
}

export interface WritebackCredentialsStatus {
  configured: boolean;
  mode: 'project_credentials' | 'env_service_account' | 'emulator' | 'unconfigured';
  firebase_project_id: string | null;
  client_email: string | null;
}

export interface WritebackAdapter {
  revokeRefreshTokens(target: WritebackTarget): Promise<{ revoked_before: string }>;
  setCustomClaims(
    target: WritebackTarget,
    claims: Record<string, unknown>,
  ): Promise<{ claims: Record<string, unknown> }>;
  setUserDisabled(target: WritebackTarget, disabled: boolean): Promise<{ disabled: boolean }>;
  getCredentialsStatus(project: ProjectRow): WritebackCredentialsStatus;
}

export class WritebackNotConfiguredError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'WritebackNotConfiguredError';
  }
}

export class WritebackUserNotFoundError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'WritebackUserNotFoundError';
  }
}

export class WritebackExecutionError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'WritebackExecutionError';
  }
}

function parseServiceAccountJson(rawJson: string): FirebaseServiceAccount {
  const parsedUnknown: unknown = JSON.parse(rawJson);
  return FirebaseServiceAccountSchema.parse(parsedUnknown);
}

function isUserNotFoundError(err: unknown): boolean {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    return (err as { code?: unknown }).code === 'auth/user-not-found';
  }
  return false;
}

function getOrCreateNamedApp(appName: string, factory: () => App): App {
  const existing = getApps().find((app) => app.name === appName);
  return existing ?? factory();
}

export interface FirebaseAdminWritebackAdapterOptions {
  encryptionKey: Buffer;
  fallbackServiceAccountPath?: string;
  authEmulatorHost?: string;
  defaultEmulatorProjectId?: string;
}

export class FirebaseAdminWritebackAdapter implements WritebackAdapter {
  public constructor(private readonly options: FirebaseAdminWritebackAdapterOptions) {}

  private resolveAuthEmulatorHost(): string | undefined {
    const raw =
      this.options.authEmulatorHost ?? process.env['FIREBASE_AUTH_EMULATOR_HOST'] ?? undefined;
    return raw && raw.trim().length > 0 ? raw.trim() : undefined;
  }

  private resolveFallbackPath(): string | undefined {
    const raw =
      this.options.fallbackServiceAccountPath ??
      process.env['FIREBASE_SERVICE_ACCOUNT_PATH'] ??
      undefined;
    return raw && raw.trim().length > 0 ? raw.trim() : undefined;
  }

  private resolveDefaultEmulatorProjectId(): string | undefined {
    const raw =
      this.options.defaultEmulatorProjectId ??
      process.env['FIREBASE_WEB_CONFIG_PROJECT_ID'] ??
      undefined;
    return raw && raw.trim().length > 0 ? raw.trim() : undefined;
  }

  public getCredentialsStatus(project: ProjectRow): WritebackCredentialsStatus {
    if (project.firebase_credentials_encrypted) {
      try {
        const decrypted = decryptSecret(
          project.firebase_credentials_encrypted,
          this.options.encryptionKey,
        );
        const sa = parseServiceAccountJson(decrypted);
        return {
          configured: true,
          mode: 'project_credentials',
          firebase_project_id: sa.project_id,
          client_email: sa.client_email,
        };
      } catch {
        return {
          configured: false,
          mode: 'unconfigured',
          firebase_project_id: project.settings.writeback_firebase_project_id,
          client_email: null,
        };
      }
    }

    const fallbackPath = this.resolveFallbackPath();
    if (fallbackPath && fs.existsSync(fallbackPath)) {
      try {
        const sa = parseServiceAccountJson(fs.readFileSync(fallbackPath, 'utf8'));
        return {
          configured: true,
          mode: 'env_service_account',
          firebase_project_id: sa.project_id,
          client_email: sa.client_email,
        };
      } catch {
        return {
          configured: false,
          mode: 'unconfigured',
          firebase_project_id: project.settings.writeback_firebase_project_id,
          client_email: null,
        };
      }
    }

    const emulatorHost = this.resolveAuthEmulatorHost();
    const emulatorProjectId =
      project.settings.writeback_firebase_project_id ?? this.resolveDefaultEmulatorProjectId();
    if (emulatorHost && emulatorProjectId) {
      return {
        configured: true,
        mode: 'emulator',
        firebase_project_id: emulatorProjectId,
        client_email: null,
      };
    }

    return {
      configured: false,
      mode: 'unconfigured',
      firebase_project_id: project.settings.writeback_firebase_project_id,
      client_email: null,
    };
  }

  private getAuthClient(target: WritebackTarget): Auth {
    if (target.encryptedCredentials) {
      const decrypted = decryptSecret(target.encryptedCredentials, this.options.encryptionKey);
      const sa = parseServiceAccountJson(decrypted);
      const digest = crypto.createHash('sha256').update(decrypted).digest('hex').slice(0, 12);
      const appName = `wt-wb-${target.projectId}-${digest}`;
      const app = getOrCreateNamedApp(appName, () =>
        initializeApp(
          {
            credential: cert({
              projectId: sa.project_id,
              clientEmail: sa.client_email,
              privateKey: sa.private_key,
            }),
            projectId: sa.project_id,
          },
          appName,
        ),
      );
      return getAuth(app);
    }

    const fallbackPath = this.resolveFallbackPath();
    if (fallbackPath && fs.existsSync(fallbackPath)) {
      const raw = fs.readFileSync(fallbackPath, 'utf8');
      const sa = parseServiceAccountJson(raw);
      const digest = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 12);
      const appName = `wt-wb-env-${digest}`;
      const app = getOrCreateNamedApp(appName, () =>
        initializeApp(
          {
            credential: cert({
              projectId: sa.project_id,
              clientEmail: sa.client_email,
              privateKey: sa.private_key,
            }),
            projectId: sa.project_id,
          },
          appName,
        ),
      );
      return getAuth(app);
    }

    const emulatorHost = this.resolveAuthEmulatorHost();
    const emulatorProjectId = target.firebaseProjectId ?? this.resolveDefaultEmulatorProjectId();
    if (emulatorHost && emulatorProjectId) {
      const appName = `wt-wb-emu-${emulatorProjectId}`;
      const app = getOrCreateNamedApp(appName, () =>
        initializeApp({ projectId: emulatorProjectId }, appName),
      );
      return getAuth(app);
    }

    throw new WritebackNotConfiguredError(
      'Firebase write-back credentials are not configured for this project',
    );
  }

  public async revokeRefreshTokens(target: WritebackTarget): Promise<{ revoked_before: string }> {
    const auth = this.getAuthClient(target);
    try {
      await auth.revokeRefreshTokens(target.externalUid);
      const user = await auth.getUser(target.externalUid);
      return {
        revoked_before: user.tokensValidAfterTime ?? new Date().toISOString(),
      };
    } catch (err) {
      if (isUserNotFoundError(err)) {
        throw new WritebackUserNotFoundError(`Firebase user not found: ${target.externalUid}`);
      }
      throw new WritebackExecutionError(
        err instanceof Error ? err.message : 'Failed to revoke Firebase refresh tokens',
      );
    }
  }

  public async setCustomClaims(
    target: WritebackTarget,
    claims: Record<string, unknown>,
  ): Promise<{ claims: Record<string, unknown> }> {
    const auth = this.getAuthClient(target);
    try {
      const user = await auth.getUser(target.externalUid);
      const merged = { ...(user.customClaims ?? {}), ...claims };
      await auth.setCustomUserClaims(target.externalUid, merged);
      return { claims: merged };
    } catch (err) {
      if (isUserNotFoundError(err)) {
        throw new WritebackUserNotFoundError(`Firebase user not found: ${target.externalUid}`);
      }
      throw new WritebackExecutionError(
        err instanceof Error ? err.message : 'Failed to set Firebase custom claims',
      );
    }
  }

  public async setUserDisabled(
    target: WritebackTarget,
    disabled: boolean,
  ): Promise<{ disabled: boolean }> {
    const auth = this.getAuthClient(target);
    try {
      await auth.updateUser(target.externalUid, { disabled });
      return { disabled };
    } catch (err) {
      if (isUserNotFoundError(err)) {
        throw new WritebackUserNotFoundError(`Firebase user not found: ${target.externalUid}`);
      }
      throw new WritebackExecutionError(
        err instanceof Error ? err.message : 'Failed to update Firebase user disabled status',
      );
    }
  }
}

export interface InMemoryFirebaseUserRecord {
  disabled: boolean;
  customClaims: Record<string, unknown>;
  tokensValidAfterTime: string | null;
  revokeCount: number;
}

export class InMemoryWritebackAdapter implements WritebackAdapter {
  private readonly users = new Map<string, InMemoryFirebaseUserRecord>();

  public constructor(
    private readonly options: {
      requireCredentials?: boolean;
      allowEmulator?: boolean;
      nowFn?: () => Date;
    } = {},
  ) {}

  public seedUser(uid: string, initial: Partial<InMemoryFirebaseUserRecord> = {}): void {
    this.users.set(uid, {
      disabled: initial.disabled ?? false,
      customClaims: structuredClone(initial.customClaims ?? {}),
      tokensValidAfterTime: initial.tokensValidAfterTime ?? null,
      revokeCount: initial.revokeCount ?? 0,
    });
  }

  public getUser(uid: string): InMemoryFirebaseUserRecord | undefined {
    const u = this.users.get(uid);
    return u ? structuredClone(u) : undefined;
  }

  public getCredentialsStatus(project: ProjectRow): WritebackCredentialsStatus {
    if (project.firebase_credentials_encrypted) {
      return {
        configured: true,
        mode: 'project_credentials',
        firebase_project_id: project.settings.writeback_firebase_project_id ?? 'in-memory-project',
        client_email: 'firebase-adminsdk@in-memory.iam.gserviceaccount.com',
      };
    }
    if (this.options.allowEmulator && project.settings.writeback_firebase_project_id) {
      return {
        configured: true,
        mode: 'emulator',
        firebase_project_id: project.settings.writeback_firebase_project_id,
        client_email: null,
      };
    }
    return {
      configured: !this.options.requireCredentials,
      mode: this.options.requireCredentials ? 'unconfigured' : 'emulator',
      firebase_project_id: project.settings.writeback_firebase_project_id,
      client_email: null,
    };
  }

  private assertConfiguredAndFindUser(target: WritebackTarget): InMemoryFirebaseUserRecord {
    const hasConfig = Boolean(
      target.encryptedCredentials || (this.options.allowEmulator && target.firebaseProjectId),
    );
    if (this.options.requireCredentials && !hasConfig) {
      throw new WritebackNotConfiguredError(
        'Firebase write-back credentials are not configured for this project',
      );
    }
    const existing = this.users.get(target.externalUid);
    if (!existing) {
      throw new WritebackUserNotFoundError(`Firebase user not found: ${target.externalUid}`);
    }
    return existing;
  }

  public revokeRefreshTokens(target: WritebackTarget): Promise<{ revoked_before: string }> {
    const user = this.assertConfiguredAndFindUser(target);
    const ts = (this.options.nowFn ?? (() => new Date()))().toISOString();
    user.tokensValidAfterTime = ts;
    user.revokeCount += 1;
    return Promise.resolve({ revoked_before: ts });
  }

  public setCustomClaims(
    target: WritebackTarget,
    claims: Record<string, unknown>,
  ): Promise<{ claims: Record<string, unknown> }> {
    const user = this.assertConfiguredAndFindUser(target);
    user.customClaims = { ...user.customClaims, ...claims };
    return Promise.resolve({ claims: structuredClone(user.customClaims) });
  }

  public setUserDisabled(
    target: WritebackTarget,
    disabled: boolean,
  ): Promise<{ disabled: boolean }> {
    const user = this.assertConfiguredAndFindUser(target);
    user.disabled = disabled;
    return Promise.resolve({ disabled });
  }
}
