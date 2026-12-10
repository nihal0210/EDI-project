import crypto from 'node:crypto';
import type { Pool } from 'pg';
import type { ProjectSettings } from '@watchtower/shared';
import { ProjectSettingsSchema } from '@watchtower/shared';
import type { ProjectsRepository } from '../interfaces.js';
import type { AdminUserRow, ApiKeyRow, PlatformAuditLogRow, ProjectRow } from '../types.js';

function mapProjectRow(row: Record<string, unknown>): ProjectRow {
  return {
    id: row['id'] as string,
    name: row['name'] as string,
    settings: ProjectSettingsSchema.parse(row['settings'] ?? {}),
    hmac_secret_encrypted: row['hmac_secret_encrypted'] as string,
    firebase_credentials_encrypted:
      (row['firebase_credentials_encrypted'] as string | null | undefined) ?? null,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapApiKeyRow(row: Record<string, unknown>): ApiKeyRow {
  return {
    id: row['id'] as string,
    project_id: row['project_id'] as string,
    kind: row['kind'] as ApiKeyRow['kind'],
    key_hash: row['key_hash'] as string,
    prefix: row['prefix'] as string,
    allowed_origins: (row['allowed_origins'] as string[] | null) ?? [],
    revoked_at: row['revoked_at'] ? new Date(row['revoked_at'] as string | Date) : null,
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapAdminUserRow(row: Record<string, unknown>): AdminUserRow {
  return {
    id: row['id'] as string,
    project_id: (row['project_id'] as string | null) ?? null,
    email: row['email'] as string,
    password_hash: row['password_hash'] as string,
    role: row['role'] as AdminUserRow['role'],
    project_ids: (row['project_ids'] as string[] | null) ?? [],
    created_at: new Date(row['created_at'] as string | Date),
  };
}

function mapAuditLogRow(row: Record<string, unknown>): PlatformAuditLogRow {
  return {
    id: row['id'] as string,
    project_id: (row['project_id'] as string | null) ?? null,
    admin_user_id: (row['admin_user_id'] as string | null) ?? null,
    action: row['action'] as string,
    detail: (row['detail'] as Record<string, unknown> | null) ?? {},
    created_at: new Date(row['created_at'] as string | Date),
  };
}

export class PgProjectsRepository implements ProjectsRepository {
  public constructor(private readonly pool: Pool) {}

  public async createProject(input: {
    id?: string;
    name: string;
    settings: ProjectSettings;
    hmac_secret_encrypted: string;
    firebase_credentials_encrypted?: string | null;
  }): Promise<ProjectRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO projects (id, name, settings, hmac_secret_encrypted, firebase_credentials_encrypted)
       VALUES ($1, $2, $3::jsonb, $4, $5)
       RETURNING *`,
      [
        id,
        input.name,
        JSON.stringify(input.settings),
        input.hmac_secret_encrypted,
        input.firebase_credentials_encrypted ?? null,
      ],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to insert project');
    return mapProjectRow(row);
  }

  public async getProjectById(projectId: string): Promise<ProjectRow | null> {
    const res = await this.pool.query('SELECT * FROM projects WHERE id = $1', [projectId]);
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapProjectRow(row) : null;
  }

  public async listProjects(): Promise<ProjectRow[]> {
    const res = await this.pool.query('SELECT * FROM projects ORDER BY created_at ASC');
    return res.rows.map((r) => mapProjectRow(r as Record<string, unknown>));
  }

  public async updateProjectSettings(
    projectId: string,
    settings: ProjectSettings,
  ): Promise<ProjectRow | null> {
    const res = await this.pool.query(
      'UPDATE projects SET settings = $2::jsonb WHERE id = $1 RETURNING *',
      [projectId, JSON.stringify(settings)],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapProjectRow(row) : null;
  }

  public async updateProjectFirebaseCredentials(
    projectId: string,
    encryptedCredentials: string | null,
  ): Promise<ProjectRow | null> {
    const res = await this.pool.query(
      'UPDATE projects SET firebase_credentials_encrypted = $2 WHERE id = $1 RETURNING *',
      [projectId, encryptedCredentials],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapProjectRow(row) : null;
  }

  public async createApiKey(input: {
    id?: string;
    project_id: string;
    kind: ApiKeyRow['kind'];
    key_hash: string;
    prefix: string;
    allowed_origins?: string[];
  }): Promise<ApiKeyRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO api_keys (id, project_id, kind, key_hash, prefix, allowed_origins)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [id, input.project_id, input.kind, input.key_hash, input.prefix, input.allowed_origins ?? []],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to insert api_key');
    return mapApiKeyRow(row);
  }

  public async listApiKeys(projectId: string): Promise<ApiKeyRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM api_keys WHERE project_id = $1 ORDER BY created_at ASC',
      [projectId],
    );
    return res.rows.map((r) => mapApiKeyRow(r as Record<string, unknown>));
  }

  public async findApiKeyByHash(keyHash: string): Promise<ApiKeyRow | null> {
    const res = await this.pool.query('SELECT * FROM api_keys WHERE key_hash = $1', [keyHash]);
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapApiKeyRow(row) : null;
  }

  public async revokeApiKey(
    projectId: string,
    keyId: string,
    revokedAt: Date = new Date(),
  ): Promise<ApiKeyRow | null> {
    const res = await this.pool.query(
      `UPDATE api_keys SET revoked_at = $3
       WHERE project_id = $1 AND id = $2
       RETURNING *`,
      [projectId, keyId, revokedAt.toISOString()],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapApiKeyRow(row) : null;
  }

  public async createAdminUser(input: {
    id?: string;
    project_id?: string | null;
    email: string;
    password_hash: string;
    role: AdminUserRow['role'];
    project_ids: string[];
  }): Promise<AdminUserRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO admin_users (id, project_id, email, password_hash, role, project_ids)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [
        id,
        input.project_id ?? null,
        input.email,
        input.password_hash,
        input.role,
        input.project_ids,
      ],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to insert admin_user');
    return mapAdminUserRow(row);
  }

  public async findAdminUserByEmail(email: string): Promise<AdminUserRow | null> {
    const res = await this.pool.query('SELECT * FROM admin_users WHERE email = $1', [email]);
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapAdminUserRow(row) : null;
  }

  public async listAdminUsersByProject(projectId: string): Promise<AdminUserRow[]> {
    const res = await this.pool.query(
      'SELECT * FROM admin_users WHERE project_id = $1 OR $1 = ANY(project_ids) ORDER BY created_at ASC',
      [projectId],
    );
    return res.rows.map((r) => mapAdminUserRow(r as Record<string, unknown>));
  }

  public async updateAdminUserProjects(
    adminId: string,
    projectIds: string[],
  ): Promise<AdminUserRow | null> {
    const res = await this.pool.query(
      'UPDATE admin_users SET project_ids = $2 WHERE id = $1 RETURNING *',
      [adminId, projectIds],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapAdminUserRow(row) : null;
  }

  public async appendAuditLog(input: {
    id?: string;
    project_id: string | null;
    admin_user_id: string | null;
    action: string;
    detail?: Record<string, unknown>;
  }): Promise<PlatformAuditLogRow> {
    const id = input.id ?? crypto.randomUUID();
    const res = await this.pool.query(
      `INSERT INTO platform_audit_log (id, project_id, admin_user_id, action, detail)
       VALUES ($1, $2, $3, $4, $5::jsonb)
       RETURNING *`,
      [id, input.project_id, input.admin_user_id, input.action, JSON.stringify(input.detail ?? {})],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) throw new Error('Failed to insert platform_audit_log');
    return mapAuditLogRow(row);
  }

  public async listAuditLogs(projectId: string, limit = 100): Promise<PlatformAuditLogRow[]> {
    const res = await this.pool.query(
      `SELECT * FROM platform_audit_log
       WHERE project_id = $1
       ORDER BY created_at DESC
       LIMIT $2`,
      [projectId, limit],
    );
    return res.rows.map((r) => mapAuditLogRow(r as Record<string, unknown>));
  }
}
