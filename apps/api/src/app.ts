import Fastify, { type FastifyInstance } from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import { MAX_INGEST_PAYLOAD_BYTES } from '@watchtower/shared';
import { registerAdminRoutes } from './admin/routes.js';
import type { EventRow, RepositoryRegistry } from './db/index.js';
import type { GeoResolver } from './enrichment/geo.js';
import { GraphService } from './graph/service.js';
import type { HealthChecker } from './health.js';
import type { RateLimiter } from './ingestion/rateLimit.js';
import { registerIngestionRoutes } from './ingestion/routes.js';
import { IngestionService } from './ingestion/service.js';
import { registerDecisionRoutes } from './response/decisionRoutes.js';
import type { WebhookDispatcher } from './response/webhooks.js';
import type { RealtimeHub } from './response/websocket.js';
import { FirebaseAdminWritebackAdapter, type WritebackAdapter } from './response/writeback.js';

export interface BuildAppOptions {
  repos: RepositoryRegistry;
  geoResolver: GeoResolver;
  rateLimiter: RateLimiter;
  healthChecker: HealthChecker;
  encryptionKey: Buffer;
  nodeEnv: string;
  jwtSecret?: string;
  graphService?: GraphService;
  webhookDispatcher?: WebhookDispatcher;
  writebackAdapter?: WritebackAdapter;
  trustProxy?: boolean;
  rateLimitMax?: number;
  rateLimitWindowSeconds?: number;
  nowFn?: () => Date;
  onEventStored?: (event: EventRow) => Promise<void>;
  realtimeHub?: RealtimeHub;
  logger?: boolean;
}

export function buildApp(options: BuildAppOptions): FastifyInstance {
  const app = Fastify({
    logger: options.logger ?? false,
    bodyLimit: MAX_INGEST_PAYLOAD_BYTES,
    trustProxy: options.trustProxy ?? false,
  });

  void app.register(cookie);
  void app.register(cors, {
    origin: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Debug-IP'],
    credentials: true,
  });

  const graphService = options.graphService ?? new GraphService(options.repos);
  const jwtSecret = options.jwtSecret ?? 'watchtower-dev-jwt-secret';

  const ingestionService = new IngestionService({
    repos: options.repos,
    geoResolver: options.geoResolver,
    encryptionKey: options.encryptionKey,
    nowFn: options.nowFn,
    onEventStored: options.onEventStored,
  });

  registerIngestionRoutes(app, {
    repos: options.repos,
    ingestionService,
    rateLimiter: options.rateLimiter,
    nodeEnv: options.nodeEnv,
    trustProxy: options.trustProxy ?? false,
    rateLimitMax: options.rateLimitMax ?? 1000,
    rateLimitWindowSeconds: options.rateLimitWindowSeconds ?? 60,
  });

  registerDecisionRoutes(app, {
    repos: options.repos,
    nowFn: options.nowFn,
  });

  const writebackAdapter =
    options.writebackAdapter ??
    new FirebaseAdminWritebackAdapter({ encryptionKey: options.encryptionKey });

  registerAdminRoutes(app, {
    repos: options.repos,
    graphService,
    encryptionKey: options.encryptionKey,
    jwtSecret,
    nodeEnv: options.nodeEnv,
    realtimeHub: options.realtimeHub,
    webhookDispatcher: options.webhookDispatcher,
    writebackAdapter,
    nowFn: options.nowFn,
  });

  if (options.realtimeHub) {
    options.realtimeHub.attachToFastify(app);
  }

  app.get('/v1/health', async (_request, reply) => {
    const [dbOk, redisOk, mlOk] = await Promise.all([
      options.healthChecker.checkDatabase(),
      options.healthChecker.checkRedis(),
      options.healthChecker.checkMlService(),
    ]);

    const status = dbOk && redisOk ? 'ok' : 'degraded';
    return reply.code(dbOk && redisOk ? 200 : 503).send({
      status,
      database: dbOk ? 'ok' : 'error',
      redis: redisOk ? 'ok' : 'error',
      ml_service: mlOk ? 'ok' : 'unavailable',
    });
  });

  return app;
}
