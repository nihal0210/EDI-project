import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  AlertSeveritySchema,
  AlertStateSchema,
  ApiKeyKindSchema,
  DEFAULT_PROJECT_SETTINGS,
  EntityTypeSchema,
  ProjectSettingsSchema,
  WebhookEventTypeSchema,
  type EntityType,
  type ProjectSettings,
} from '@watchtower/shared';
import { verifyPassword } from '../auth/password.js';
import {
  parseCookieValue,
  SESSION_COOKIE_NAME,
  signAdminSessionJwt,
  verifyAdminSessionJwt,
  type AdminSessionClaims,
} from '../auth/session.js';
import { encryptSecret, generateApiKey, generateProjectHmacSecret } from '../crypto/secrets.js';
import type { RepositoryRegistry } from '../db/index.js';
import type { GraphService } from '../graph/service.js';
import { buildReportPdfBuffer } from '../reports/pdf.js';
import { explainAlertPlainLanguage, generateAndStoreReport } from '../reports/service.js';
import type { WebhookDispatcher } from '../response/webhooks.js';
import type { RealtimeHub } from '../response/websocket.js';
import {
  FirebaseAdminWritebackAdapter,
  FirebaseServiceAccountSchema,
  RESERVED_CUSTOM_CLAIM_KEYS,
  WritebackExecutionError,
  WritebackNotConfiguredError,
  WritebackUserNotFoundError,
  type WritebackAdapter,
} from '../response/writeback.js';

export interface AdminRouteConfig {
  repos: RepositoryRegistry;
  graphService: GraphService;
  encryptionKey: Buffer;
  jwtSecret: string;
  nodeEnv: string;
  realtimeHub?: RealtimeHub;
  webhookDispatcher?: WebhookDispatcher;
  writebackAdapter?: WritebackAdapter;
  nowFn?: () => Date;
}

const LoginBodySchema = z.object({
  email: z.email(),
  password: z.string().min(1),
});

const CreateProjectBodySchema = z.object({
  name: z.string().min(1).max(120),
});

const CreateKeyBodySchema = z.object({
  kind: ApiKeyKindSchema,
  allowed_origins: z.array(z.string().min(1)).optional(),
});

const UpdateAlertBodySchema = z.object({
  state: AlertStateSchema,
});

const CreateWebhookBodySchema = z.object({
  url: z.url(),
  secret: z.string().min(8).optional(),
  event_types: z.array(WebhookEventTypeSchema).default([]),
  active: z.boolean().default(true),
});

function setSessionCookie(reply: FastifyReply, token: string, nodeEnv: string): void {
  reply.setCookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: nodeEnv === 'production',
    path: '/',
    maxAge: 7 * 24 * 60 * 60,
  });
}

async function requireAdmin(
  request: FastifyRequest,
  reply: FastifyReply,
  jwtSecret: string,
): Promise<AdminSessionClaims | null> {
  const cookieToken =
    request.cookies[SESSION_COOKIE_NAME] ??
    parseCookieValue(request.headers.cookie, SESSION_COOKIE_NAME);
  if (!cookieToken) {
    await reply.code(401).send({ error: 'Authentication required' });
    return null;
  }
  const claims = await verifyAdminSessionJwt(cookieToken, jwtSecret);
  if (!claims) {
    await reply.code(401).send({ error: 'Invalid or expired session' });
    return null;
  }
  return claims;
}

async function resolveProjectId(
  request: FastifyRequest,
  reply: FastifyReply,
  claims: AdminSessionClaims,
): Promise<string | null> {
  const headerProject = request.headers['x-project-id'];
  const queryObj = request.query as Record<string, unknown> | undefined;
  const queryProject = typeof queryObj?.['project_id'] === 'string' ? queryObj['project_id'] : null;
  const chosen =
    (typeof headerProject === 'string' && headerProject.length > 0 ? headerProject : null) ??
    queryProject ??
    claims.project_ids[0] ??
    null;

  if (!chosen) {
    await reply.code(400).send({ error: 'No project available for admin' });
    return null;
  }
  if (!claims.project_ids.includes(chosen)) {
    await reply.code(403).send({ error: 'Forbidden project access' });
    return null;
  }
  return chosen;
}

function adjustThresholdsForFalsePositive(
  settings: ProjectSettings,
  ruleOrDetector: string,
): ProjectSettings {
  const next = structuredClone(settings);
  if (ruleOrDetector === 'rule_r1') {
    next.thresholds.r1_repeated_failed_logins.count += 1;
  } else if (ruleOrDetector === 'rule_r2') {
    next.thresholds.r2_concurrent_sessions.count += 1;
  } else if (ruleOrDetector === 'rule_r3') {
    next.thresholds.r3_multiple_source_ips.count += 1;
  } else if (ruleOrDetector === 'rule_r5') {
    next.thresholds.r5_request_burst.count += 2;
  }
  return next;
}

export function registerAdminRoutes(app: FastifyInstance, config: AdminRouteConfig): void {
  const nowFn = config.nowFn ?? (() => new Date());
  const writebackAdapter =
    config.writebackAdapter ??
    new FirebaseAdminWritebackAdapter({ encryptionKey: config.encryptionKey });

  app.post('/api/auth/login', async (request, reply) => {
    const parsed = LoginBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Valid email and password are required' });
    }

    const admin = await config.repos.projects.findAdminUserByEmail(parsed.data.email);
    if (!admin) {
      return reply.code(401).send({ error: 'Invalid credentials' });
    }

    const valid = await verifyPassword(admin.password_hash, parsed.data.password);
    if (!valid) {
      return reply.code(401).send({ error: 'Invalid credentials' });
    }

    const claims: AdminSessionClaims = {
      sub: admin.id,
      email: admin.email,
      role: admin.role,
      project_ids: admin.project_ids,
    };
    const token = await signAdminSessionJwt(claims, config.jwtSecret);
    setSessionCookie(reply, token, config.nodeEnv);

    const allProjects = await config.repos.projects.listProjects();
    const visibleProjects = allProjects
      .filter((p) => admin.project_ids.includes(p.id))
      .map((p) => ({ id: p.id, name: p.name, created_at: p.created_at.toISOString() }));

    return reply.code(200).send({
      admin: {
        id: admin.id,
        email: admin.email,
        role: admin.role,
        project_ids: admin.project_ids,
      },
      projects: visibleProjects,
    });
  });

  app.post('/api/auth/logout', (_request, reply) => {
    reply.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    return reply.code(200).send({ ok: true });
  });

  app.get('/api/auth/me', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;

    const allProjects = await config.repos.projects.listProjects();
    const visibleProjects = allProjects
      .filter((p) => claims.project_ids.includes(p.id))
      .map((p) => ({ id: p.id, name: p.name, created_at: p.created_at.toISOString() }));

    return reply.code(200).send({
      admin: {
        id: claims.sub,
        email: claims.email,
        role: claims.role,
        project_ids: claims.project_ids,
      },
      projects: visibleProjects,
    });
  });

  app.get('/api/projects', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const all = await config.repos.projects.listProjects();
    return reply.code(200).send({
      projects: all
        .filter((p) => claims.project_ids.includes(p.id))
        .map((p) => ({
          id: p.id,
          name: p.name,
          settings: p.settings,
          created_at: p.created_at.toISOString(),
        })),
    });
  });

  app.post('/api/projects', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const parsed = CreateProjectBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Project name is required' });
    }

    const project = await config.repos.projects.createProject({
      name: parsed.data.name,
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), config.encryptionKey),
    });

    const pkPair = generateApiKey('pk');
    const skPair = generateApiKey('sk');
    await config.repos.projects.createApiKey({
      project_id: project.id,
      kind: 'pk',
      key_hash: pkPair.keyHash,
      prefix: pkPair.prefix,
    });
    await config.repos.projects.createApiKey({
      project_id: project.id,
      kind: 'sk',
      key_hash: skPair.keyHash,
      prefix: skPair.prefix,
    });

    const nextProjectIds = [...new Set([...claims.project_ids, project.id])];
    await config.repos.projects.updateAdminUserProjects(claims.sub, nextProjectIds);
    const updatedToken = await signAdminSessionJwt(
      { ...claims, project_ids: nextProjectIds },
      config.jwtSecret,
    );
    setSessionCookie(reply, updatedToken, config.nodeEnv);

    await config.repos.projects.appendAuditLog({
      project_id: project.id,
      admin_user_id: claims.sub,
      action: 'project.created',
      detail: { name: project.name },
    });

    return reply.code(201).send({
      project: {
        id: project.id,
        name: project.name,
        settings: project.settings,
        created_at: project.created_at.toISOString(),
      },
      keys: {
        pk: pkPair.rawKey,
        sk: skPair.rawKey,
      },
    });
  });

  app.get<{ Params: { id: string } }>('/api/projects/:id/keys', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    if (!claims.project_ids.includes(request.params.id)) {
      return reply.code(403).send({ error: 'Forbidden project access' });
    }
    const keys = await config.repos.projects.listApiKeys(request.params.id);
    return reply.code(200).send({
      keys: keys.map((k) => ({
        id: k.id,
        kind: k.kind,
        prefix: k.prefix,
        allowed_origins: k.allowed_origins,
        revoked_at: k.revoked_at ? k.revoked_at.toISOString() : null,
        created_at: k.created_at.toISOString(),
      })),
    });
  });

  app.post<{ Params: { id: string } }>('/api/projects/:id/keys', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    if (!claims.project_ids.includes(request.params.id)) {
      return reply.code(403).send({ error: 'Forbidden project access' });
    }
    const parsed = CreateKeyBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Valid key kind (pk or sk) is required' });
    }

    const pair = generateApiKey(parsed.data.kind);
    const created = await config.repos.projects.createApiKey({
      project_id: request.params.id,
      kind: parsed.data.kind,
      key_hash: pair.keyHash,
      prefix: pair.prefix,
      allowed_origins: parsed.data.allowed_origins ?? [],
    });

    await config.repos.projects.appendAuditLog({
      project_id: request.params.id,
      admin_user_id: claims.sub,
      action: 'api_key.created',
      detail: { key_id: created.id, kind: created.kind },
    });

    return reply.code(201).send({
      key: {
        id: created.id,
        kind: created.kind,
        prefix: created.prefix,
        allowed_origins: created.allowed_origins,
        revoked_at: null,
        created_at: created.created_at.toISOString(),
      },
      raw_key: pair.rawKey,
    });
  });

  app.delete<{ Params: { id: string } }>('/api/keys/:id', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;

    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const revoked = await config.repos.projects.revokeApiKey(projectId, request.params.id, nowFn());
    if (!revoked) {
      return reply.code(404).send({ error: 'API key not found in project' });
    }

    await config.repos.projects.appendAuditLog({
      project_id: projectId,
      admin_user_id: claims.sub,
      action: 'api_key.revoked',
      detail: { key_id: revoked.id },
    });

    return reply.code(200).send({ ok: true, id: revoked.id });
  });

  app.get<{ Params: { id: string } }>('/api/projects/:id/settings', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    if (!claims.project_ids.includes(request.params.id)) {
      return reply.code(403).send({ error: 'Forbidden project access' });
    }
    const project = await config.repos.projects.getProjectById(request.params.id);
    if (!project) return reply.code(404).send({ error: 'Project not found' });
    return reply.code(200).send({ settings: project.settings });
  });

  app.put<{ Params: { id: string } }>('/api/projects/:id/settings', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    if (!claims.project_ids.includes(request.params.id)) {
      return reply.code(403).send({ error: 'Forbidden project access' });
    }
    const parsed = ProjectSettingsSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Invalid settings payload' });
    }
    const updated = await config.repos.projects.updateProjectSettings(
      request.params.id,
      parsed.data,
    );
    if (!updated) return reply.code(404).send({ error: 'Project not found' });

    await config.repos.projects.appendAuditLog({
      project_id: request.params.id,
      admin_user_id: claims.sub,
      action: 'settings.updated',
    });

    return reply.code(200).send({ settings: updated.settings });
  });

  app.get('/api/overview', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const now = nowFn();
    const activeCutoffMs = now.getTime() - 15 * 60_000;
    const oneMinuteCutoffMs = now.getTime() - 60_000;

    const [users, events, alerts] = await Promise.all([
      config.repos.entities.listMonitoredUsers(projectId),
      config.repos.events.listEvents(projectId, { limit: 1000 }),
      config.repos.detection.listAlerts(projectId),
    ]);

    const activeUsersNow = users.filter((u) => u.last_seen.getTime() >= activeCutoffMs).length;
    const eventsLastMinute = events.filter(
      (e) => e.ts.getTime() >= oneMinuteCutoffMs && e.ts.getTime() <= now.getTime(),
    ).length;

    const openAlertsBySeverity = { low: 0, medium: 0, high: 0, critical: 0 };
    for (const alert of alerts) {
      if (alert.state === 'open' || alert.state === 'investigating') {
        openAlertsBySeverity[alert.severity] += 1;
      }
    }

    const riskDistribution = { ACTIVE: 0, SUSPICIOUS: 0, CRITICAL: 0 };
    for (const user of users) {
      riskDistribution[user.current_status] += 1;
    }

    let loginSuccessCount = 0;
    let loginTotalCount = 0;
    const bucketCounts = new Map<string, number>();

    for (const ev of events) {
      if (ev.type === 'login_success') {
        loginSuccessCount += 1;
        loginTotalCount += 1;
      } else if (ev.type === 'login_failed') {
        loginTotalCount += 1;
      }
      const bucket = `${ev.ts.toISOString().slice(0, 16)}:00Z`;
      bucketCounts.set(bucket, (bucketCounts.get(bucket) ?? 0) + 1);
    }

    const loginSuccessRate =
      loginTotalCount > 0 ? Math.round((loginSuccessCount / loginTotalCount) * 1000) / 10 : 100;

    const topRiskyUsers = [...users]
      .sort((a, b) => b.current_risk - a.current_risk)
      .slice(0, 5)
      .map((u) => ({
        id: u.id,
        external_uid: u.external_uid,
        current_risk: u.current_risk,
        current_status: u.current_status,
        last_seen: u.last_seen.toISOString(),
      }));

    const eventSeries = [...bucketCounts.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .slice(-24)
      .map(([ts, count]) => ({ ts, count }));

    return reply.code(200).send({
      project_id: projectId,
      connected: events.length > 0,
      total_events: events.length,
      active_users_now: activeUsersNow,
      events_per_minute: eventsLastMinute,
      open_alerts_by_severity: openAlertsBySeverity,
      risk_distribution: riskDistribution,
      login_success_rate: loginSuccessRate,
      top_risky_users: topRiskyUsers,
      event_series: eventSeries,
    });
  });

  app.get('/api/graph', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const q = request.query as Record<string, string | undefined>;
    const at = q['at'] ? new Date(q['at']) : undefined;
    const from = q['from'] ? new Date(q['from']) : undefined;
    const to = q['to'] ? new Date(q['to']) : undefined;
    const user = q['user'] && q['user'].length > 0 ? q['user'] : undefined;
    const expand = q['expand'] && q['expand'].length > 0 ? q['expand'] : undefined;
    const depth = q['depth'] ? Number.parseInt(q['depth'], 10) : undefined;

    let minRisk = q['min_risk'] !== undefined ? Number.parseInt(q['min_risk'], 10) : undefined;
    // Section 11.4: default live explorer shows SUSPICIOUS/CRITICAL users (min_risk >= 30) and their neighbours
    if (minRisk === undefined && !at && !user && !expand && !from && !to) {
      minRisk = 30;
    }

    let entityTypes: EntityType[] | undefined;
    if (q['entity_types']) {
      entityTypes = q['entity_types']
        .split(',')
        .map((t) => EntityTypeSchema.safeParse(t.trim()))
        .filter((r): r is { success: true; data: EntityType } => r.success)
        .map((r) => r.data);
    }

    const events = await config.repos.events.listEvents(projectId, { limit: 1000 });
    const firstEv = events[0];
    const lastEv = events[events.length - 1];
    const timelineBounds =
      firstEv && lastEv
        ? { min_ts: firstEv.ts.toISOString(), max_ts: lastEv.ts.toISOString() }
        : null;

    // Pure replay mode when `at` is set without seed/range filters
    if (at && !user && !expand && !from && !to && minRisk === undefined && !entityTypes) {
      const snap = await config.graphService.getGraphAt(projectId, at);
      return reply.code(200).send({ ...snap, timeline_bounds: timelineBounds });
    }

    const filtered = await config.graphService.getGraph(projectId, {
      at,
      from,
      to,
      user,
      min_risk: minRisk,
      entity_types: entityTypes,
      expand,
      depth,
    });
    return reply.code(200).send({ ...filtered, timeline_bounds: timelineBounds });
  });

  app.get('/api/users', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const q = request.query as Record<string, string | undefined>;
    const search = q['q']?.toLowerCase();
    const statusFilter = q['status'];

    const [users, devices] = await Promise.all([
      config.repos.entities.listMonitoredUsers(projectId),
      config.repos.entities.listDevices(projectId),
    ]);

    const deviceCounts = new Map<string, number>();
    for (const d of devices) {
      deviceCounts.set(d.user_id, (deviceCounts.get(d.user_id) ?? 0) + 1);
    }

    const filtered = users
      .filter((u) => {
        if (search && !u.external_uid.toLowerCase().includes(search)) return false;
        if (statusFilter && u.current_status !== statusFilter) return false;
        return true;
      })
      .map((u) => ({
        id: u.id,
        external_uid: u.external_uid,
        first_seen: u.first_seen.toISOString(),
        last_seen: u.last_seen.toISOString(),
        current_risk: u.current_risk,
        current_status: u.current_status,
        device_count: deviceCounts.get(u.id) ?? 0,
      }));

    return reply.code(200).send({ users: filtered });
  });

  app.get<{ Params: { id: string } }>('/api/users/:id', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const targetParam = request.params.id;
    const isUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
      targetParam,
    );
    const user =
      (isUuid ? await config.repos.entities.getMonitoredUserById(projectId, targetParam) : null) ??
      (await config.repos.entities.getMonitoredUserByExternalUid(projectId, targetParam));

    if (!user) {
      return reply.code(404).send({ error: 'Monitored user not found' });
    }

    const [devices, sessions, events, alerts, snapshots, ips, resources] = await Promise.all([
      config.repos.entities.listDevicesByUser(projectId, user.id),
      config.repos.entities.listSessionsByUser(projectId, user.id),
      config.repos.events.listEvents(projectId, { user_id: user.id, limit: 200 }),
      config.repos.detection.listAlerts(projectId, { user_id: user.id }),
      config.repos.detection.listRiskSnapshots(projectId, user.id, 20),
      config.repos.entities.listIpEntities(projectId),
      config.repos.entities.listResources(projectId),
    ]);

    const ipMap = new Map(ips.map((ip) => [ip.id, ip]));
    const resourceMap = new Map(resources.map((r) => [r.id, r]));

    const lastIpByDevice = new Map<string, string>();
    const userIpIds = new Set<string>();
    const userResourceIds = new Set<string>();
    for (const ev of events) {
      if (ev.device_id && ev.ip_id) lastIpByDevice.set(ev.device_id, ev.ip_id);
      if (ev.ip_id) userIpIds.add(ev.ip_id);
      if (ev.resource_id) userResourceIds.add(ev.resource_id);
    }

    const blastSnap = await config.graphService.getGraph(projectId, {
      user: user.id,
      depth: 2,
    });

    const latestSnap = snapshots[0];
    return reply.code(200).send({
      user: {
        id: user.id,
        external_uid: user.external_uid,
        first_seen: user.first_seen.toISOString(),
        last_seen: user.last_seen.toISOString(),
        current_risk: user.current_risk,
        current_status: user.current_status,
      },
      reasons: latestSnap?.reasons ?? [],
      devices: devices.map((d) => {
        const ipId = lastIpByDevice.get(d.id);
        const ip = ipId ? ipMap.get(ipId) : undefined;
        return {
          id: d.id,
          device_key: d.device_key,
          first_seen: d.first_seen.toISOString(),
          last_seen: d.last_seen.toISOString(),
          ua_browser: d.ua_browser,
          ua_os: d.ua_os,
          ua_device_class: d.ua_device_class,
          last_city: ip?.city ?? null,
          last_country: ip?.country ?? null,
          last_asn: ip?.asn ?? null,
        };
      }),
      locations: [...userIpIds]
        .map((id) => ipMap.get(id))
        .filter((ip): ip is NonNullable<typeof ip> => Boolean(ip))
        .map((ip) => ({
          id: ip.id,
          country: ip.country,
          city: ip.city,
          lat: ip.lat,
          lon: ip.lon,
          asn: ip.asn,
          isp: ip.isp,
          last_seen: ip.last_seen.toISOString(),
        })),
      resources: [...userResourceIds]
        .map((id) => resourceMap.get(id))
        .filter((r): r is NonNullable<typeof r> => Boolean(r))
        .map((r) => ({
          id: r.id,
          name: r.name,
          sensitivity: r.sensitivity,
          first_seen: r.first_seen.toISOString(),
        })),
      events: events
        .slice(-100)
        .reverse()
        .map((ev) => ({
          id: ev.id,
          event_id: ev.event_id,
          type: ev.type,
          ts: ev.ts.toISOString(),
          status: ev.status,
          error_code: ev.error_code,
          resource: ev.resource_id ? (resourceMap.get(ev.resource_id)?.name ?? null) : null,
          city: ev.ip_id ? (ipMap.get(ev.ip_id)?.city ?? null) : null,
          source: ev.source,
        })),
      sessions: sessions.map((s) => ({
        id: s.id,
        session_key: s.session_key,
        started_at: s.started_at.toISOString(),
        ended_at: s.ended_at ? s.ended_at.toISOString() : null,
      })),
      alerts: await Promise.all(
        alerts.map(async (a) => ({
          id: a.id,
          rule_or_detector: a.rule_or_detector,
          severity: a.severity,
          title: a.title,
          state: a.state,
          reasons: a.reasons,
          plain_summary: await explainAlertPlainLanguage({
            alert: a,
            externalUid: user.external_uid,
            currentRisk: user.current_risk,
          }),
          created_at: a.created_at.toISOString(),
        })),
      ),
      blast_radius: {
        nodes: blastSnap.nodes.filter((n) => n.id !== user.id),
        edges_count: blastSnap.edges.length,
      },
    });
  });

  app.get('/api/alerts', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const q = request.query as Record<string, string | undefined>;
    const stateParsed = q['state'] ? AlertStateSchema.safeParse(q['state']) : null;
    const sevParsed = q['severity'] ? AlertSeveritySchema.safeParse(q['severity']) : null;

    const [alerts, users] = await Promise.all([
      config.repos.detection.listAlerts(projectId, {
        state: stateParsed?.success ? stateParsed.data : undefined,
        severity: sevParsed?.success ? sevParsed.data : undefined,
        user_id: q['user_id'],
      }),
      config.repos.entities.listMonitoredUsers(projectId),
    ]);

    const userMap = new Map(users.map((u) => [u.id, u]));
    return reply.code(200).send({
      alerts: alerts.map((a) => {
        const u = a.user_id ? userMap.get(a.user_id) : undefined;
        return {
          id: a.id,
          project_id: a.project_id,
          user_id: a.user_id,
          external_uid: u?.external_uid ?? null,
          current_risk: u?.current_risk ?? 0,
          rule_or_detector: a.rule_or_detector,
          severity: a.severity,
          title: a.title,
          reasons: a.reasons,
          state: a.state,
          created_at: a.created_at.toISOString(),
          updated_at: a.updated_at.toISOString(),
        };
      }),
    });
  });

  app.patch<{ Params: { id: string } }>('/api/alerts/:id', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const parsed = UpdateAlertBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Valid alert state is required' });
    }

    const updated = await config.repos.detection.updateAlertState(
      projectId,
      request.params.id,
      parsed.data.state,
      nowFn(),
    );
    if (!updated) {
      return reply.code(404).send({ error: 'Alert not found' });
    }

    if (parsed.data.state === 'false_positive') {
      const project = await config.repos.projects.getProjectById(projectId);
      if (project) {
        const nextSettings = adjustThresholdsForFalsePositive(
          project.settings,
          updated.rule_or_detector,
        );
        await config.repos.projects.updateProjectSettings(projectId, nextSettings);
      }
    }

    await config.repos.projects.appendAuditLog({
      project_id: projectId,
      admin_user_id: claims.sub,
      action: 'alert.state_changed',
      detail: { alert_id: updated.id, state: updated.state },
    });

    if (config.realtimeHub) {
      config.realtimeHub.broadcast(projectId, {
        type: 'alert_updated',
        project_id: projectId,
        alert: updated,
      });
    }

    return reply.code(200).send({
      alert: {
        ...updated,
        created_at: updated.created_at.toISOString(),
        updated_at: updated.updated_at.toISOString(),
      },
    });
  });

  app.get('/api/content-protection', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const [project, users, devices, signals, alerts] = await Promise.all([
      config.repos.projects.getProjectById(projectId),
      config.repos.entities.listMonitoredUsers(projectId),
      config.repos.entities.listDevices(projectId),
      config.repos.detection.listSignals(projectId),
      config.repos.detection.listAlerts(projectId),
    ]);

    const userMap = new Map(users.map((u) => [u.id, u]));
    const devicesByUser = new Map<string, typeof devices>();
    for (const dev of devices) {
      const list = devicesByUser.get(dev.user_id) ?? [];
      list.push(dev);
      devicesByUser.set(dev.user_id, list);
    }

    const latestSharingByUser = new Map<string, (typeof signals)[number]>();
    for (const sig of signals) {
      if (sig.signal_type !== 'account_sharing_suspected' || !sig.user_id) continue;
      const existing = latestSharingByUser.get(sig.user_id);
      if (!existing || sig.created_at.getTime() > existing.created_at.getTime()) {
        latestSharingByUser.set(sig.user_id, sig);
      }
    }

    const sharingSuspects = [...latestSharingByUser.entries()]
      .map(([userId, sig]) => {
        const user = userMap.get(userId);
        const ev = sig.evidence;
        const features =
          typeof ev['features'] === 'object' && ev['features'] !== null
            ? (ev['features'] as Record<string, number>)
            : {};
        const involvedDevices = Array.isArray(ev['involved_devices'])
          ? (ev['involved_devices'] as string[])
          : [];
        return {
          user_id: userId,
          external_uid: user?.external_uid ?? userId,
          current_risk: user?.current_risk ?? 0,
          current_status: user?.current_status ?? 'ACTIVE',
          sharing_score:
            typeof ev['sharing_score'] === 'number' ? ev['sharing_score'] : sig.probability,
          features: {
            f_sim_far: features['f_sim_far'] ?? 0,
            f_devices: features['f_devices'] ?? 0,
            f_offhome: features['f_offhome'] ?? 0,
            f_churn: features['f_churn'] ?? 0,
            f_clusters: features['f_clusters'] ?? 0,
          },
          involved_devices: involvedDevices,
          device_count: (devicesByUser.get(userId) ?? []).length,
          detected_at: sig.created_at.toISOString(),
        };
      })
      .sort((a, b) => b.sharing_score - a.sharing_score);

    const scrapingTypes = new Set([
      'faster_than_realtime',
      'sequential_sweep',
      'automation_user_agent',
      'seek_sweep',
      'download_volume',
    ]);
    const scrapingAlerts = alerts
      .filter(
        (a) =>
          a.rule_or_detector.startsWith('scraping') ||
          a.reasons.some((r) => scrapingTypes.has(r.signal)),
      )
      .map((a) => {
        const user = a.user_id ? userMap.get(a.user_id) : undefined;
        return {
          id: a.id,
          user_id: a.user_id,
          external_uid: user?.external_uid ?? null,
          rule_or_detector: a.rule_or_detector,
          severity: a.severity,
          title: a.title,
          state: a.state,
          reasons: a.reasons,
          created_at: a.created_at.toISOString(),
        };
      });

    const userDevices = users.map((u) => ({
      user_id: u.id,
      external_uid: u.external_uid,
      current_risk: u.current_risk,
      current_status: u.current_status,
      devices: (devicesByUser.get(u.id) ?? []).map((d) => ({
        id: d.id,
        device_key: d.device_key,
        ua_browser: d.ua_browser,
        ua_os: d.ua_os,
        ua_device_class: d.ua_device_class,
        first_seen: d.first_seen.toISOString(),
        last_seen: d.last_seen.toISOString(),
      })),
    }));

    return reply.code(200).send({
      device_limit: project?.settings.thresholds.account_sharing.device_limit ?? null,
      automation_user_agents: project?.settings.thresholds.scraping.s3_automation_user_agents ?? [],
      sharing_suspects: sharingSuspects,
      scraping_alerts: scrapingAlerts,
      user_devices: userDevices,
    });
  });

  app.get('/api/reports', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const reports = await config.repos.responseAndReports.listReports(projectId);
    return reply.code(200).send({
      reports: reports.map((r) => ({
        id: r.id,
        project_id: r.project_id,
        period_start: r.period_start.toISOString(),
        period_end: r.period_end.toISOString(),
        metrics: r.metrics,
        summary_text: r.summary_text,
        created_at: r.created_at.toISOString(),
      })),
    });
  });

  app.post('/api/reports/generate', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const bodySchema = z
      .object({
        period_days: z.number().int().positive().max(90).optional(),
      })
      .optional();
    const parsed = bodySchema.safeParse(request.body);
    const days = parsed.success ? (parsed.data?.period_days ?? 7) : 7;

    const periodEnd = nowFn();
    const periodStart = new Date(periodEnd.getTime() - days * 86_400_000);

    const report = await generateAndStoreReport({
      repos: config.repos,
      projectId,
      periodStart,
      periodEnd,
    });

    await config.repos.projects.appendAuditLog({
      project_id: projectId,
      admin_user_id: claims.sub,
      action: 'report.generated',
      detail: { report_id: report.id, period_days: days },
    });

    return reply.code(201).send({
      report: {
        id: report.id,
        project_id: report.project_id,
        period_start: report.period_start.toISOString(),
        period_end: report.period_end.toISOString(),
        metrics: report.metrics,
        summary_text: report.summary_text,
        created_at: report.created_at.toISOString(),
      },
    });
  });

  app.get<{ Params: { id: string } }>('/api/reports/:id/pdf', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const reports = await config.repos.responseAndReports.listReports(projectId);
    const report = reports.find((r) => r.id === request.params.id);
    if (!report) {
      return reply.code(404).send({ error: 'Report not found' });
    }

    const project = await config.repos.projects.getProjectById(projectId);
    const pdfBuf = buildReportPdfBuffer(report, project?.name ?? 'Watchtower');
    reply.header('content-type', 'application/pdf');
    reply.header(
      'content-disposition',
      `attachment; filename="watchtower-report-${report.id}.pdf"`,
    );
    return reply.code(200).send(pdfBuf);
  });

  app.get('/api/webhooks', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const endpoints = await config.repos.responseAndReports.listWebhookEndpoints(projectId);
    return reply.code(200).send({
      webhooks: endpoints.map((e) => ({
        id: e.id,
        url: e.url,
        event_types: e.event_types,
        active: e.active,
        created_at: e.created_at.toISOString(),
      })),
    });
  });

  app.post('/api/webhooks', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const parsed = CreateWebhookBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: 'Valid webhook endpoint payload is required' });
    }

    const secret = parsed.data.secret ?? `whsec_${generateProjectHmacSecret().slice(0, 24)}`;
    const endpoint = await config.repos.responseAndReports.createWebhookEndpoint({
      project_id: projectId,
      url: parsed.data.url,
      secret_encrypted: encryptSecret(secret, config.encryptionKey),
      event_types: parsed.data.event_types,
      active: parsed.data.active,
    });

    return reply.code(201).send({
      webhook: {
        id: endpoint.id,
        url: endpoint.url,
        event_types: endpoint.event_types,
        active: endpoint.active,
        created_at: endpoint.created_at.toISOString(),
      },
      secret,
    });
  });

  app.post<{ Params: { id: string } }>('/api/webhooks/:id/test', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const endpoints = await config.repos.responseAndReports.listWebhookEndpoints(projectId);
    const endpoint = endpoints.find((e) => e.id === request.params.id);
    if (!endpoint) return reply.code(404).send({ error: 'Webhook endpoint not found' });

    if (!config.webhookDispatcher) {
      return reply.code(503).send({ error: 'Webhook dispatcher unavailable' });
    }

    const testAlert = await config.repos.detection.createAlert({
      project_id: projectId,
      rule_or_detector: 'webhook_test',
      severity: 'low',
      title: 'Watchtower webhook connectivity test',
      reasons: [],
      state: 'resolved',
    });

    await config.webhookDispatcher.sendRawTest(endpoint, testAlert.id, {
      id: testAlert.id,
      type: 'risk_status_changed',
      created_at: nowFn().toISOString(),
      project_id: projectId,
      user: 'test-user',
      alert: { id: testAlert.id, severity: 'low', title: testAlert.title },
      risk: { score: 0, status: 'ACTIVE' },
      reasons: [],
      suggested_action: 'none',
    });

    return reply.code(200).send({ ok: true });
  });

  app.get<{ Params: { id: string } }>('/api/projects/:id/writeback', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    if (!claims.project_ids.includes(request.params.id)) {
      return reply.code(403).send({ error: 'Forbidden project access' });
    }
    const project = await config.repos.projects.getProjectById(request.params.id);
    if (!project) return reply.code(404).send({ error: 'Project not found' });

    return reply.code(200).send({
      writeback_enabled: project.settings.writeback_enabled,
      writeback_firebase_project_id: project.settings.writeback_firebase_project_id,
      credentials_status: writebackAdapter.getCredentialsStatus(project),
    });
  });

  app.put<{ Params: { id: string } }>(
    '/api/projects/:id/writeback-credentials',
    async (request, reply) => {
      const claims = await requireAdmin(request, reply, config.jwtSecret);
      if (!claims) return;
      if (!claims.project_ids.includes(request.params.id)) {
        return reply.code(403).send({ error: 'Forbidden project access' });
      }
      const project = await config.repos.projects.getProjectById(request.params.id);
      if (!project) return reply.code(404).send({ error: 'Project not found' });

      const bodySchema = z.object({
        service_account_json: z
          .union([z.string().min(1), z.record(z.string(), z.unknown())])
          .optional(),
        firebase_project_id: z.string().min(1).nullable().optional(),
      });
      const parsedBody = bodySchema.safeParse(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ error: 'Invalid write-back credentials payload' });
      }

      let updatedProject = project;
      if (parsedBody.data.service_account_json !== undefined) {
        let saRaw: unknown;
        try {
          saRaw =
            typeof parsedBody.data.service_account_json === 'string'
              ? JSON.parse(parsedBody.data.service_account_json)
              : parsedBody.data.service_account_json;
        } catch {
          return reply.code(400).send({ error: 'service_account_json must be valid JSON' });
        }
        const saParsed = FirebaseServiceAccountSchema.safeParse(saRaw);
        if (!saParsed.success) {
          return reply.code(400).send({
            error: 'Service account JSON must include project_id, client_email, and private_key',
          });
        }
        const encrypted = encryptSecret(JSON.stringify(saParsed.data), config.encryptionKey);
        const saved = await config.repos.projects.updateProjectFirebaseCredentials(
          project.id,
          encrypted,
        );
        if (!saved) return reply.code(404).send({ error: 'Project not found' });
        updatedProject = saved;

        const nextSettings: ProjectSettings = {
          ...updatedProject.settings,
          writeback_firebase_project_id:
            parsedBody.data.firebase_project_id !== undefined
              ? parsedBody.data.firebase_project_id
              : saParsed.data.project_id,
        };
        const withSettings = await config.repos.projects.updateProjectSettings(
          project.id,
          nextSettings,
        );
        if (withSettings) updatedProject = withSettings;
      } else if (parsedBody.data.firebase_project_id !== undefined) {
        const nextSettings: ProjectSettings = {
          ...updatedProject.settings,
          writeback_firebase_project_id: parsedBody.data.firebase_project_id,
        };
        const withSettings = await config.repos.projects.updateProjectSettings(
          project.id,
          nextSettings,
        );
        if (withSettings) updatedProject = withSettings;
      }

      await config.repos.projects.appendAuditLog({
        project_id: project.id,
        admin_user_id: claims.sub,
        action: 'writeback.credentials_updated',
        detail: {
          firebase_project_id: updatedProject.settings.writeback_firebase_project_id,
          has_service_account: Boolean(updatedProject.firebase_credentials_encrypted),
        },
      });

      return reply.code(200).send({
        writeback_enabled: updatedProject.settings.writeback_enabled,
        writeback_firebase_project_id: updatedProject.settings.writeback_firebase_project_id,
        credentials_status: writebackAdapter.getCredentialsStatus(updatedProject),
      });
    },
  );

  app.delete<{ Params: { id: string } }>(
    '/api/projects/:id/writeback-credentials',
    async (request, reply) => {
      const claims = await requireAdmin(request, reply, config.jwtSecret);
      if (!claims) return;
      if (!claims.project_ids.includes(request.params.id)) {
        return reply.code(403).send({ error: 'Forbidden project access' });
      }
      const updated = await config.repos.projects.updateProjectFirebaseCredentials(
        request.params.id,
        null,
      );
      if (!updated) return reply.code(404).send({ error: 'Project not found' });

      await config.repos.projects.appendAuditLog({
        project_id: request.params.id,
        admin_user_id: claims.sub,
        action: 'writeback.credentials_cleared',
      });

      return reply.code(200).send({
        writeback_enabled: updated.settings.writeback_enabled,
        writeback_firebase_project_id: updated.settings.writeback_firebase_project_id,
        credentials_status: writebackAdapter.getCredentialsStatus(updated),
      });
    },
  );

  const handleWritebackError = (reply: FastifyReply, err: unknown) => {
    if (err instanceof WritebackNotConfiguredError) {
      return reply.code(400).send({ error: err.message });
    }
    if (err instanceof WritebackUserNotFoundError) {
      return reply.code(404).send({ error: err.message });
    }
    if (err instanceof WritebackExecutionError) {
      return reply.code(502).send({ error: err.message });
    }
    throw err;
  };

  app.post('/api/actions/revoke-sessions', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const project = await config.repos.projects.getProjectById(projectId);
    if (!project?.settings.writeback_enabled) {
      return reply.code(403).send({ error: 'Firebase write-back is disabled for this project' });
    }

    const body = z.object({ user_id: z.string().min(1) }).safeParse(request.body);
    if (!body.success) {
      return reply.code(400).send({ error: 'user_id is required' });
    }

    try {
      const result = await writebackAdapter.revokeRefreshTokens({
        projectId,
        externalUid: body.data.user_id,
        firebaseProjectId: project.settings.writeback_firebase_project_id,
        encryptedCredentials: project.firebase_credentials_encrypted,
      });

      await config.repos.projects.appendAuditLog({
        project_id: projectId,
        admin_user_id: claims.sub,
        action: 'writeback.revoke_sessions',
        detail: { user_id: body.data.user_id, revoked_before: result.revoked_before },
      });

      return await reply.code(200).send({
        ok: true,
        user_id: body.data.user_id,
        revoked_before: result.revoked_before,
      });
    } catch (err) {
      return handleWritebackError(reply, err);
    }
  });

  app.post('/api/actions/custom-claim', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const project = await config.repos.projects.getProjectById(projectId);
    if (!project?.settings.writeback_enabled) {
      return reply.code(403).send({ error: 'Firebase write-back is disabled for this project' });
    }

    const body = z
      .object({
        user_id: z.string().min(1),
        claims: z
          .record(z.string().min(1), z.union([z.string(), z.number(), z.boolean(), z.null()]))
          .optional(),
      })
      .safeParse(request.body);
    if (!body.success) {
      return reply.code(400).send({ error: 'user_id and valid claims map are required' });
    }

    const targetClaims = body.data.claims ?? { watchtower_flagged: true };
    const claimKeys = Object.keys(targetClaims);
    if (claimKeys.length === 0) {
      return reply.code(400).send({ error: 'At least one custom claim key is required' });
    }
    const reserved = claimKeys.find((k) => RESERVED_CUSTOM_CLAIM_KEYS.has(k));
    if (reserved) {
      return reply
        .code(400)
        .send({ error: `Reserved Firebase claim key cannot be set: ${reserved}` });
    }

    try {
      const result = await writebackAdapter.setCustomClaims(
        {
          projectId,
          externalUid: body.data.user_id,
          firebaseProjectId: project.settings.writeback_firebase_project_id,
          encryptedCredentials: project.firebase_credentials_encrypted,
        },
        targetClaims,
      );

      await config.repos.projects.appendAuditLog({
        project_id: projectId,
        admin_user_id: claims.sub,
        action: 'writeback.custom_claim',
        detail: { user_id: body.data.user_id, claims: result.claims },
      });

      return await reply.code(200).send({
        ok: true,
        user_id: body.data.user_id,
        claims: result.claims,
      });
    } catch (err) {
      return handleWritebackError(reply, err);
    }
  });

  app.post('/api/actions/disable-user', async (request, reply) => {
    const claims = await requireAdmin(request, reply, config.jwtSecret);
    if (!claims) return;
    const projectId = await resolveProjectId(request, reply, claims);
    if (!projectId) return;

    const project = await config.repos.projects.getProjectById(projectId);
    if (!project?.settings.writeback_enabled) {
      return reply.code(403).send({ error: 'Firebase write-back is disabled for this project' });
    }

    const body = z
      .object({
        user_id: z.string().min(1),
        disabled: z.boolean().optional(),
      })
      .safeParse(request.body);
    if (!body.success) {
      return reply.code(400).send({ error: 'user_id is required' });
    }
    const disabled = body.data.disabled ?? true;

    try {
      const result = await writebackAdapter.setUserDisabled(
        {
          projectId,
          externalUid: body.data.user_id,
          firebaseProjectId: project.settings.writeback_firebase_project_id,
          encryptedCredentials: project.firebase_credentials_encrypted,
        },
        disabled,
      );

      await config.repos.projects.appendAuditLog({
        project_id: projectId,
        admin_user_id: claims.sub,
        action: 'writeback.disable_user',
        detail: { user_id: body.data.user_id, disabled: result.disabled },
      });

      return await reply.code(200).send({
        ok: true,
        user_id: body.data.user_id,
        disabled: result.disabled,
      });
    } catch (err) {
      return handleWritebackError(reply, err);
    }
  });
}
