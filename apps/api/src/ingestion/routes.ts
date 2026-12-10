import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { MAX_EVENT_BATCH_SIZE } from '@watchtower/shared';
import { hashApiKey } from '../crypto/secrets.js';
import type { RepositoryRegistry } from '../db/index.js';
import { normalizeIp } from '../enrichment/geo.js';
import type { RateLimiter } from './rateLimit.js';
import type { IngestionService } from './service.js';

const RawBatchEnvelopeSchema = z.object({
  events: z.array(z.unknown()).min(1).max(MAX_EVENT_BATCH_SIZE),
});

export interface IngestionRouteConfig {
  repos: RepositoryRegistry;
  ingestionService: IngestionService;
  rateLimiter: RateLimiter;
  nodeEnv: string;
  trustProxy: boolean;
  rateLimitMax: number;
  rateLimitWindowSeconds: number;
}

function extractBearerToken(authHeader: string | undefined): string | null {
  if (!authHeader) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  return match?.[1] ?? null;
}

function extractRequestOrigin(request: FastifyRequest): string | null {
  const origin = request.headers.origin;
  if (typeof origin === 'string' && origin.length > 0) {
    return origin;
  }
  const referer = request.headers.referer;
  if (typeof referer === 'string' && referer.length > 0) {
    try {
      return new URL(referer).origin;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Resolves the client IP strictly per FR-ING-3 and FR-ING-6.
 * X-Debug-IP is honored ONLY when nodeEnv === 'development' and never in production.
 */
export function resolveClientIp(
  request: FastifyRequest,
  options: { nodeEnv: string; trustProxy: boolean },
): string {
  if (options.nodeEnv === 'development') {
    const debugIp = request.headers['x-debug-ip'];
    if (typeof debugIp === 'string' && debugIp.trim().length > 0) {
      return normalizeIp(debugIp);
    }
  }

  if (options.trustProxy) {
    const forwarded = request.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
      const firstIp = forwarded.split(',')[0];
      if (firstIp && firstIp.trim().length > 0) {
        return normalizeIp(firstIp);
      }
    }
  }

  return normalizeIp(request.ip);
}

export function registerIngestionRoutes(app: FastifyInstance, config: IngestionRouteConfig): void {
  app.post('/v1/events', async (request, reply) => {
    const token = extractBearerToken(request.headers.authorization);
    if (!token || (!token.startsWith('pk_') && !token.startsWith('sk_'))) {
      return reply.code(401).send({ error: 'Missing or invalid API key' });
    }

    let apiKey;
    try {
      apiKey = await config.repos.projects.findApiKeyByHash(hashApiKey(token));
    } catch {
      return reply.code(503).send({ error: 'Database unavailable; please retry' });
    }
    if (!apiKey || apiKey.revoked_at !== null) {
      return reply.code(401).send({ error: 'Invalid or revoked API key' });
    }

    if (apiKey.kind === 'pk' && apiKey.allowed_origins.length > 0) {
      const reqOrigin = extractRequestOrigin(request);
      if (!reqOrigin || !apiKey.allowed_origins.includes(reqOrigin)) {
        return reply.code(403).send({ error: 'Origin not allowed for publishable key' });
      }
    }

    let rl;
    try {
      rl = await config.rateLimiter.check(
        apiKey.id,
        config.rateLimitMax,
        config.rateLimitWindowSeconds,
      );
    } catch {
      return reply.code(503).send({ error: 'Rate limiter unavailable; please retry' });
    }
    if (!rl.allowed) {
      return reply.code(429).send({ error: 'Rate limit exceeded' });
    }

    const envelope = RawBatchEnvelopeSchema.safeParse(request.body);
    if (!envelope.success) {
      return reply.code(400).send({
        error: 'Request body must contain an events array of 1 to 100 items',
      });
    }

    let project;
    try {
      project = await config.repos.projects.getProjectById(apiKey.project_id);
    } catch {
      return reply.code(503).send({ error: 'Database unavailable; please retry' });
    }
    if (!project) {
      return reply.code(401).send({ error: 'Project not found for API key' });
    }

    const clientIp = resolveClientIp(request, {
      nodeEnv: config.nodeEnv,
      trustProxy: config.trustProxy,
    });
    const userAgent =
      typeof request.headers['user-agent'] === 'string' ? request.headers['user-agent'] : undefined;

    try {
      const result = await config.ingestionService.ingestBatch({
        project,
        rawEvents: envelope.data.events,
        clientIp,
        userAgent,
      });

      return await reply.code(200).send(result);
    } catch {
      return reply.code(503).send({ error: 'Ingestion temporarily unavailable; please retry' });
    }
  });
}
