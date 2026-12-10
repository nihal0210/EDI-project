import { DEFAULT_PROJECT_SETTINGS } from '@watchtower/shared';
import { hashPassword } from '../auth/password.js';
import { encryptSecret, generateApiKey, generateProjectHmacSecret } from '../crypto/secrets.js';
import type { AdminUserRow, ProjectRow, RepositoryRegistry } from '../db/index.js';

export interface SeedDefaultAdminOptions {
  repos: RepositoryRegistry;
  encryptionKey: Buffer;
  email?: string;
  password?: string;
  projectName?: string;
}

export interface SeedDefaultAdminResult {
  admin: AdminUserRow;
  project: ProjectRow;
  created: boolean;
  pkPlain?: string;
  skPlain?: string;
}

export async function ensureDefaultAdminUser(
  options: SeedDefaultAdminOptions,
): Promise<SeedDefaultAdminResult> {
  const email = (options.email ?? 'admin@watchtower.local').trim().toLowerCase();
  const password = options.password ?? 'WatchtowerAdmin!2026';
  const existing = await options.repos.projects.findAdminUserByEmail(email);
  if (existing) {
    const projectId = existing.project_id ?? existing.project_ids[0];
    const existingProject = projectId
      ? await options.repos.projects.getProjectById(projectId)
      : null;
    if (existingProject) {
      return { admin: existing, project: existingProject, created: false };
    }
  }

  const hmacSecret = generateProjectHmacSecret();
  const project = await options.repos.projects.createProject({
    name: options.projectName ?? 'Watchtower Default Project',
    settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
    hmac_secret_encrypted: encryptSecret(hmacSecret, options.encryptionKey),
  });

  const pkPair = generateApiKey('pk');
  const skPair = generateApiKey('sk');
  await options.repos.projects.createApiKey({
    project_id: project.id,
    kind: 'pk',
    key_hash: pkPair.keyHash,
    prefix: pkPair.prefix,
    allowed_origins: ['http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:4173'],
  });
  await options.repos.projects.createApiKey({
    project_id: project.id,
    kind: 'sk',
    key_hash: skPair.keyHash,
    prefix: skPair.prefix,
  });

  const passwordHash = await hashPassword(password);
  const admin = existing
    ? ((await options.repos.projects.updateAdminUserProjects(existing.id, [
        ...existing.project_ids,
        project.id,
      ])) ?? existing)
    : await options.repos.projects.createAdminUser({
        project_id: project.id,
        email,
        password_hash: passwordHash,
        role: 'owner',
        project_ids: [project.id],
      });

  return { admin, project, created: true, pkPlain: pkPair.rawKey, skPlain: skPair.rawKey };
}
