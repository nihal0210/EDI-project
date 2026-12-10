import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { hashApiKey } from '../crypto/secrets.js';
import type { ApiKeyRow, RepositoryRegistry } from '../db/index.js';
import { computeUserRisk } from '../detection/risk.js';
import { computeSuggestedAction } from './suggestedAction.js';

export interface DecisionRouteConfig {
  repos: RepositoryRegistry;
  nowFn?: () => Date;
}

const ACTIVE_DEVICE_WINDOW_MS = 5 * 60 * 1000;

function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  return match?.[1] ?? null;
}

async function authenticateSecretKey(
  request: FastifyRequest,
  reply: FastifyReply,
  repos: RepositoryRegistry,
): Promise<ApiKeyRow | null> {
  const token = extractBearerToken(request.headers.authorization);
  if (!token) {
    await reply.code(401).send({ error: 'Missing Authorization Bearer key' });
    return null;
  }

  const keyRow = await repos.projects.findApiKeyByHash(hashApiKey(token));
  if (!keyRow || keyRow.revoked_at !== null) {
    await reply.code(401).send({ error: 'Invalid or revoked API key' });
    return null;
  }

  if (keyRow.kind !== 'sk') {
    await reply.code(403).send({ error: 'Secret key (sk_) required for decision API' });
    return null;
  }

  return keyRow;
}

export function registerDecisionRoutes(app: FastifyInstance, config: DecisionRouteConfig): void {
  const nowFn = config.nowFn ?? (() => new Date());

  app.get<{ Params: { external_uid: string } }>(
    '/v1/users/:external_uid/risk',
    async (request, reply) => {
      const apiKey = await authenticateSecretKey(request, reply, config.repos);
      if (!apiKey) return;

      const project = await config.repos.projects.getProjectById(apiKey.project_id);
      if (!project) {
        return reply.code(401).send({ error: 'Project not found' });
      }

      const now = nowFn();
      const externalUid = request.params.external_uid;
      const user = await config.repos.entities.getMonitoredUserByExternalUid(
        project.id,
        externalUid,
      );

      if (!user) {
        return reply.code(200).send({
          external_uid: externalUid,
          score: 0,
          status: 'ACTIVE',
          as_of: now.toISOString(),
          reasons: [],
          suggested_action: 'none',
          sharing_score: 0,
          active_devices: 0,
        });
      }

      const maxAgeMinutes = project.settings.thresholds.signal_max_age_minutes;
      const [activeSignals, allUserSignals, devices, sessions] = await Promise.all([
        config.repos.detection.listActiveSignals(project.id, user.id, now, maxAgeMinutes),
        config.repos.detection.listSignals(project.id, user.id),
        config.repos.entities.listDevicesByUser(project.id, user.id),
        config.repos.entities.listSessionsByUser(project.id, user.id),
      ]);

      const evaluation = computeUserRisk(activeSignals, now, {
        halfLifeMinutes: project.settings.thresholds.risk_half_life_minutes,
        maxAgeMinutes,
      });

      const latestSharing = activeSignals.find(
        (s) => s.signal_type === 'account_sharing_suspected',
      );
      const activeDeviceCutoff = now.getTime() - ACTIVE_DEVICE_WINDOW_MS;
      const activeDeviceIds = new Set<string>();
      for (const s of sessions) {
        if (s.ended_at !== null || !s.device_id) continue;
        const lastActiveMs = (s.last_heartbeat_at ?? s.started_at).getTime();
        if (lastActiveMs >= activeDeviceCutoff) {
          activeDeviceIds.add(s.device_id);
        }
      }

      const activeDevicesCount =
        activeDeviceIds.size > 0
          ? activeDeviceIds.size
          : devices.filter((d) => d.last_seen.getTime() >= activeDeviceCutoff).length;

      return reply.code(200).send({
        external_uid: externalUid,
        score: evaluation.score,
        status: evaluation.status,
        as_of: evaluation.as_of,
        reasons: evaluation.reasons.map((r) => ({
          signal: r.signal,
          probability: r.decayed_probability,
          summary: r.summary,
        })),
        suggested_action: computeSuggestedAction(evaluation.score, allUserSignals, now),
        sharing_score: latestSharing ? latestSharing.probability : 0,
        active_devices: activeDevicesCount,
      });
    },
  );

  app.get<{ Params: { external_uid: string } }>(
    '/v1/users/:external_uid/devices',
    async (request, reply) => {
      const apiKey = await authenticateSecretKey(request, reply, config.repos);
      if (!apiKey) return;

      const projectId = apiKey.project_id;
      const externalUid = request.params.external_uid;
      const user = await config.repos.entities.getMonitoredUserByExternalUid(
        projectId,
        externalUid,
      );

      if (!user) {
        return reply.code(200).send({ external_uid: externalUid, devices: [] });
      }

      const now = nowFn();
      const activeCutoff = now.getTime() - ACTIVE_DEVICE_WINDOW_MS;

      const [devices, sessions, recentEvents, ipEntities] = await Promise.all([
        config.repos.entities.listDevicesByUser(projectId, user.id),
        config.repos.entities.listSessionsByUser(projectId, user.id),
        config.repos.events.listEvents(projectId, { user_id: user.id, limit: 250 }),
        config.repos.entities.listIpEntities(projectId),
      ]);

      const ipById = new Map(ipEntities.map((ip) => [ip.id, ip]));
      const lastIpByDeviceId = new Map<string, string>();
      for (const ev of recentEvents) {
        if (ev.device_id && ev.ip_id) {
          lastIpByDeviceId.set(ev.device_id, ev.ip_id);
        }
      }

      const activeDeviceIds = new Set<string>();
      for (const s of sessions) {
        if (s.ended_at !== null || !s.device_id) continue;
        const lastActiveMs = (s.last_heartbeat_at ?? s.started_at).getTime();
        if (lastActiveMs >= activeCutoff) {
          activeDeviceIds.add(s.device_id);
        }
      }

      return reply.code(200).send({
        external_uid: externalUid,
        devices: devices.map((d) => {
          const ipId = lastIpByDeviceId.get(d.id);
          const ip = ipId ? ipById.get(ipId) : undefined;
          return {
            device_key: d.device_key,
            first_seen: d.first_seen.toISOString(),
            last_seen: d.last_seen.toISOString(),
            browser: d.ua_browser,
            os: d.ua_os,
            device_class: d.ua_device_class,
            last_city: ip?.city ?? null,
            last_asn: ip?.asn ?? null,
            active_now: activeDeviceIds.has(d.id),
          };
        }),
      });
    },
  );
}
