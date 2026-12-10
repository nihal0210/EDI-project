import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { Redis } from 'ioredis';
import { Pool } from 'pg';
import { DEFAULT_PROJECT_SETTINGS, type IngestEvent } from '@watchtower/shared';
import {
  convertLanlAuthLines,
  evaluateAlertsAgainstLabels,
  generateScenario,
  type EvaluatedAlertRecord,
  type EvaluationSummary,
  type ScenarioLabel,
  type SimulatorScenarioName,
} from '@watchtower/simulator';
import { buildApp } from '../app.js';
import {
  encryptSecret,
  generateApiKey,
  generateProjectHmacSecret,
  parseEncryptionKey,
} from '../crypto/secrets.js';
import {
  createInMemoryRepositories,
  createPgRepositories,
  type RepositoryRegistry,
} from '../db/index.js';
import { BaselineDetector } from '../detection/baselines.js';
import { AccountSharingDetector } from '../detection/accountSharing.js';
import { createDefaultDetectors, DetectionEngine } from '../detection/engine.js';
import { GraphAnalyticsDetector } from '../detection/graphAnalytics.js';
import { createPhase5Rules } from '../detection/rules.js';
import { ScrapingDetector } from '../detection/scraping.js';
import { FixtureResolver } from '../enrichment/geo.js';
import { GraphService } from '../graph/service.js';
import { LiveHealthChecker } from '../health.js';
import { IngestionService } from '../ingestion/service.js';
import { RedisRateLimiter } from '../ingestion/rateLimit.js';
import { HttpMlScorerClient } from '../ml/client.js';
import { processStoredEvent } from '../pipeline/processor.js';

const ATTACK_SCENARIOS: readonly SimulatorScenarioName[] = [
  'brute_force',
  'compromise_chain',
  'rapid_logins',
  'multi_ip',
  'burst',
  'impossible_travel',
  'new_country',
  'credential_stuffing',
  'account_sharing',
  'device_hopping',
  'scraping_realtime_exceeded',
  'sequential_sweep',
  'bot_user_agent',
];

const HARD_NEGATIVE_SCENARIOS: readonly SimulatorScenarioName[] = [
  'benign_two_devices_home',
  'benign_travel',
  'benign_forgotten_password',
];

export type EvalConfigName = 'rules_only' | 'rules_baselines_graph' | 'full_hybrid';

interface SuiteItem {
  debugIp: string;
  userAgent: string;
  events: IngestEvent[];
}

export interface MixedEvaluationSuite {
  seed: number;
  transmissions: SuiteItem[];
  labels: ScenarioLabel[];
  benignEventCount: number;
  attackEventCount: number;
  benignEventShare: number;
}

const RULES_ONLY_SIGNALS = new Set([
  'repeated_failed_logins',
  'concurrent_sessions',
  'multiple_source_ips',
  'compromise_chain',
  'request_burst',
]);

function remapUserPrefix(events: readonly IngestEvent[], prefix: string): IngestEvent[] {
  return events.map((ev) => ({
    ...ev,
    event_id: crypto.randomUUID(),
    ...(ev.external_uid ? { external_uid: `${prefix}-${ev.external_uid}` } : {}),
    ...(ev.session_id ? { session_id: `${prefix}-${ev.session_id}` } : {}),
    ...(ev.device_id ? { device_id: `${prefix}-${ev.device_id}` } : {}),
  }));
}

export function buildMixedEvaluationSuite(seed: number, baseMs: number): MixedEvaluationSuite {
  const transmissions: SuiteItem[] = [];
  const labels: ScenarioLabel[] = [];
  let benignEventCount = 0;
  let attackEventCount = 0;

  // 16 independent normal_day batches (~320 benign events) so benign traffic is >70%
  for (let batch = 0; batch < 16; batch += 1) {
    const gen = generateScenario({
      scenario: 'normal_day',
      seed: seed * 100 + batch,
      baseTimeMs: baseMs + batch * 30_000,
    });
    const prefix = `s${String(seed)}-b${String(batch)}`;
    for (const tx of gen.transmissions) {
      const remapped = remapUserPrefix(tx.events, prefix);
      transmissions.push({
        debugIp: tx.debugIp,
        userAgent: tx.userAgent,
        events: remapped,
      });
      benignEventCount += remapped.length;
    }
    for (const lbl of gen.labels) {
      labels.push({
        ...lbl,
        user: `${prefix}-${lbl.user}`,
      });
    }
  }

  for (const hn of HARD_NEGATIVE_SCENARIOS) {
    const targetUser = `s${String(seed)}-hn-${hn}`;
    const gen = generateScenario({
      scenario: hn,
      seed: seed * 1000 + hn.length,
      baseTimeMs: baseMs,
      targetUser,
    });
    for (const tx of gen.transmissions) {
      transmissions.push({
        debugIp: tx.debugIp,
        userAgent: tx.userAgent,
        events: tx.events,
      });
      benignEventCount += tx.events.length;
    }
    labels.push(...gen.labels);
  }

  for (let i = 0; i < ATTACK_SCENARIOS.length; i += 1) {
    const scenario = ATTACK_SCENARIOS[i];
    if (!scenario) continue;
    const targetUser = `s${String(seed)}-atk-${scenario}`;
    const gen = generateScenario({
      scenario,
      seed: seed * 2000 + i,
      baseTimeMs: baseMs + i * 5_000,
      targetUser,
    });
    for (const tx of gen.transmissions) {
      transmissions.push({
        debugIp: tx.debugIp,
        userAgent: tx.userAgent,
        events: tx.events,
      });
      attackEventCount += tx.events.length;
    }
    labels.push(...gen.labels);
  }

  const total = benignEventCount + attackEventCount;
  return {
    seed,
    transmissions,
    labels,
    benignEventCount,
    attackEventCount,
    benignEventShare: total > 0 ? benignEventCount / total : 0,
  };
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx] ?? 0;
}

function summarizeLatencies(samplesMs: readonly number[]): {
  mean_ms: number;
  p95_ms: number;
  p99_ms: number;
  max_ms: number;
} {
  const sorted = [...samplesMs].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mean = sorted.length > 0 ? sum / sorted.length : 0;
  return {
    mean_ms: Math.round(mean * 100) / 100,
    p95_ms: Math.round(percentile(sorted, 95) * 100) / 100,
    p99_ms: Math.round(percentile(sorted, 99) * 100) / 100,
    max_ms: Math.round((sorted[sorted.length - 1] ?? 0) * 100) / 100,
  };
}

async function runSuiteAgainstConfig(options: {
  suite: MixedEvaluationSuite;
  configName: EvalConfigName;
  encryptionKey: Buffer;
  nowDate: Date;
  mlClient?: HttpMlScorerClient;
}): Promise<{ summary: EvaluationSummary; eventLatenciesMs: number[] }> {
  const repos = createInMemoryRepositories();
  const project = await repos.projects.createProject({
    name: `eval-${options.configName}-${String(options.suite.seed)}`,
    settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
    hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), options.encryptionKey),
  });

  const detectors =
    options.configName === 'rules_only'
      ? createPhase5Rules()
      : options.configName === 'rules_baselines_graph'
        ? [
            ...createPhase5Rules(),
            new AccountSharingDetector(),
            new ScrapingDetector(),
            new BaselineDetector(),
            new GraphAnalyticsDetector(),
          ]
        : createDefaultDetectors();

  const detectionEngine = new DetectionEngine(
    repos,
    detectors,
    options.configName === 'full_hybrid' ? options.mlClient : undefined,
  );
  const ingestionService = new IngestionService({
    repos,
    geoResolver: new FixtureResolver(),
    encryptionKey: options.encryptionKey,
    nowFn: () => options.nowDate,
  });

  const eventLatenciesMs: number[] = [];

  for (const tx of options.suite.transmissions) {
    await ingestionService.ingestBatch({
      project,
      rawEvents: tx.events,
      clientIp: tx.debugIp,
      userAgent: tx.userAgent,
    });
  }

  const allEvents = await repos.events.listEvents(project.id, { limit: 10_000 });
  for (const ev of allEvents) {
    const t0 = performance.now();
    await processStoredEvent(repos, project.id, ev.id);
    await detectionEngine.processEvent(ev);
    eventLatenciesMs.push(performance.now() - t0);
  }

  const [alerts, users] = await Promise.all([
    repos.detection.listAlerts(project.id),
    repos.entities.listMonitoredUsers(project.id),
  ]);
  const userMap = new Map(users.map((u) => [u.id, u.external_uid]));

  const evaluatedAlerts: EvaluatedAlertRecord[] = alerts.map((a) => ({
    id: a.id,
    external_uid: a.user_id ? (userMap.get(a.user_id) ?? null) : null,
    rule_or_detector: a.rule_or_detector,
    severity: a.severity,
    signals: [...new Set(a.reasons.map((r) => r.signal))],
    created_at: a.created_at.toISOString(),
  }));

  const summary = evaluateAlertsAgainstLabels({
    labels: options.suite.labels,
    alerts: evaluatedAlerts,
    benignEventShare: options.suite.benignEventShare,
  });

  return { summary, eventLatenciesMs };
}

function aggregateSeedSummaries(summaries: readonly EvaluationSummary[]): EvaluationSummary {
  const signalMap = new Map<
    string,
    { tp: number; fp: number; fn: number; delays: number[]; maxDelay: number | null }
  >();
  let totalLabels = 0;
  let posLabels = 0;
  let negLabels = 0;
  let hardNegCritical = 0;
  let shareSum = 0;

  for (const s of summaries) {
    totalLabels += s.total_labels;
    posLabels += s.positive_labels;
    negLabels += s.negative_labels;
    hardNegCritical += s.hard_negative_critical_alerts;
    shareSum += s.benign_event_share;

    for (const det of s.per_detector) {
      const cur = signalMap.get(det.detector_or_signal) ?? {
        tp: 0,
        fp: 0,
        fn: 0,
        delays: [],
        maxDelay: null,
      };
      cur.tp += det.tp;
      cur.fp += det.fp;
      cur.fn += det.fn;
      if (det.mean_delay_ms !== null) cur.delays.push(det.mean_delay_ms);
      if (det.max_delay_ms !== null) {
        cur.maxDelay =
          cur.maxDelay === null ? det.max_delay_ms : Math.max(cur.maxDelay, det.max_delay_ms);
      }
      signalMap.set(det.detector_or_signal, cur);
    }
  }

  let tp = 0;
  let fp = 0;
  let fn = 0;
  const perDetector = [...signalMap.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([signal, v]) => {
      tp += v.tp;
      fp += v.fp;
      fn += v.fn;
      const precision = v.tp + v.fp > 0 ? Math.round((v.tp / (v.tp + v.fp)) * 10_000) / 10_000 : 1;
      const recall = v.tp + v.fn > 0 ? Math.round((v.tp / (v.tp + v.fn)) * 10_000) / 10_000 : 1;
      const f1 =
        precision + recall > 0
          ? Math.round(((2 * precision * recall) / (precision + recall)) * 10_000) / 10_000
          : 0;
      const meanDelay =
        v.delays.length > 0
          ? Math.round(v.delays.reduce((a, b) => a + b, 0) / v.delays.length)
          : null;
      return {
        detector_or_signal: signal,
        tp: v.tp,
        fp: v.fp,
        fn: v.fn,
        precision,
        recall,
        f1,
        mean_delay_ms: meanDelay,
        max_delay_ms: v.maxDelay,
      };
    });

  const precision = tp + fp > 0 ? Math.round((tp / (tp + fp)) * 10_000) / 10_000 : 1;
  const recall = tp + fn > 0 ? Math.round((tp / (tp + fn)) * 10_000) / 10_000 : 1;
  const f1 =
    precision + recall > 0
      ? Math.round(((2 * precision * recall) / (precision + recall)) * 10_000) / 10_000
      : 0;

  return {
    total_labels: totalLabels,
    positive_labels: posLabels,
    negative_labels: negLabels,
    benign_event_share: Math.round((shareSum / summaries.length) * 10_000) / 10_000,
    hard_negative_critical_alerts: hardNegCritical,
    per_detector: perDetector,
    overall: { tp, fp, fn, precision, recall, f1 },
  };
}

async function findFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close();
        reject(new Error('Failed to get free port'));
        return;
      }
      const { port } = addr;
      srv.close(() => {
        resolve(port);
      });
    });
  });
}

async function startTrainedMlService(
  mlDir: string,
  modelDir: string,
): Promise<{ mlUrl: string; close: () => Promise<void> }> {
  const port = await findFreePort();
  const mlUrl = `http://127.0.0.1:${String(port)}`;
  const proc = spawn('python', ['app.py'], {
    cwd: mlDir,
    env: { ...process.env, PORT: String(port), MODEL_DIR: modelDir },
    stdio: 'ignore',
  });

  const deadline = Date.now() + 15_000;
  let healthy = false;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${mlUrl}/health`);
      if (res.ok) {
        healthy = true;
        break;
      }
    } catch {
      // waiting for uvicorn
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  if (!healthy) {
    proc.kill();
    throw new Error('ML service failed to start for Phase 13 evaluation');
  }

  return {
    mlUrl,
    close: async () => {
      proc.kill();
      await new Promise((r) => setTimeout(r, 200));
    },
  };
}

async function trainMlForProject(mlUrl: string, projectId: string): Promise<void> {
  const trainBase = Date.parse('2026-12-09T10:00:00.000Z');
  const sessions: Array<
    Array<{
      type: string;
      timestamp: string;
      resource: string | null;
      ip_hash: string | null;
      status: string | null;
    }>
  > = [];

  for (let b = 0; b < 8; b += 1) {
    const gen = generateScenario({
      scenario: 'normal_day',
      seed: 901 + b,
      baseTimeMs: trainBase + b * 600_000,
    });
    for (const tx of gen.transmissions) {
      sessions.push(
        tx.events.map((e) => ({
          type: e.type,
          timestamp: e.timestamp,
          resource: e.resource ?? null,
          ip_hash: tx.debugIp,
          status: e.status ?? null,
        })),
      );
    }
  }

  const res = await fetch(`${mlUrl}/train`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ project_id: projectId, sessions }),
  });
  if (!res.ok) {
    throw new Error(`ML /train failed: ${String(res.status)}`);
  }
}

async function runPerformanceBenchmarks(options: {
  repos: RepositoryRegistry;
  pool: Pool;
  redis: Redis;
  encryptionKey: Buffer;
}): Promise<{
  ingestion_events: number;
  ingestion_duration_ms: number;
  ingestion_events_per_sec: number;
  processing_events: number;
  processing_latency: { mean_ms: number; p95_ms: number; p99_ms: number; max_ms: number };
  replay_events: number;
  replay_10k_nodes: number;
  replay_10k_edges: number;
  replay_10k_mean_ms: number;
  replay_10k_max_ms: number;
  decision_api_requests: number;
  decision_api_latency: { mean_ms: number; p95_ms: number; p99_ms: number; max_ms: number };
}> {
  const project = await options.repos.projects.createProject({
    name: `Phase13 Perf Benchmark ${crypto.randomUUID().slice(0, 8)}`,
    settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
    hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), options.encryptionKey),
  });
  const pkPair = generateApiKey('pk');
  const skPair = generateApiKey('sk');
  await options.repos.projects.createApiKey({
    project_id: project.id,
    kind: 'pk',
    key_hash: pkPair.keyHash,
    prefix: pkPair.prefix,
    allowed_origins: [],
  });
  await options.repos.projects.createApiKey({
    project_id: project.id,
    kind: 'sk',
    key_hash: skPair.keyHash,
    prefix: skPair.prefix,
    allowed_origins: [],
  });

  const graphService = new GraphService(options.repos);
  const app = buildApp({
    repos: options.repos,
    geoResolver: new FixtureResolver(),
    rateLimiter: new RedisRateLimiter(options.redis),
    healthChecker: new LiveHealthChecker(options.pool, options.redis),
    encryptionKey: options.encryptionKey,
    graphService,
    rateLimitMax: 100_000,
    nodeEnv: 'development',
  });
  const apiUrl = await app.listen({ port: 0, host: '127.0.0.1' });

  try {
    // 1. Ingestion throughput: 1,000 events (20 batches x 50 events) over HTTP -> Postgres
    const baseMs = Date.now() - 3_600_000;
    const totalIngest = 1000;
    const batchSize = 50;
    const tIngestStart = performance.now();
    for (let b = 0; b < totalIngest / batchSize; b += 1) {
      const events: IngestEvent[] = Array.from({ length: batchSize }, (_, k) => ({
        event_id: crypto.randomUUID(),
        type: k % 5 === 0 ? 'login_success' : 'resource_access',
        timestamp: new Date(baseMs + (b * batchSize + k) * 1000).toISOString(),
        external_uid: `perf-user-${String((b * batchSize + k) % 40)}`,
        session_id: `perf-sess-${String((b * batchSize + k) % 80)}`,
        device_id: `perf-dev-${String((b * batchSize + k) % 40)}`,
        ...(k % 5 === 0 ? {} : { resource: `course42/lesson-${String(k % 20)}` }),
        status: 'ok',
        source: 'sdk',
      }));
      const res = await fetch(`${apiUrl}/v1/events`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${pkPair.rawKey}`,
          'x-debug-ip': '203.0.113.10',
        },
        body: JSON.stringify({ events }),
      });
      if (!res.ok) {
        throw new Error(`Benchmark ingest failed: ${String(res.status)}`);
      }
    }
    const ingestionDurationMs = performance.now() - tIngestStart;
    const ingestionEventsPerSec =
      Math.round((totalIngest / (ingestionDurationMs / 1000)) * 10) / 10;

    // 2. Per-event processing latency (500 events through processStoredEvent + DetectionEngine)
    const detectionEngine = new DetectionEngine(options.repos);
    const storedForProc = await options.repos.events.listEvents(project.id, { limit: 500 });
    const procLatencies: number[] = [];
    for (const ev of storedForProc) {
      const t0 = performance.now();
      await processStoredEvent(options.repos, project.id, ev.id);
      await detectionEngine.processEvent(ev);
      procLatencies.push(performance.now() - t0);
    }

    // 3. Decision API latency (100 real HTTP GET /v1/users/:uid/risk calls)
    const decisionLatencies: number[] = [];
    for (let i = 0; i < 100; i += 1) {
      const uid = `perf-user-${String(i % 40)}`;
      const t0 = performance.now();
      const res = await fetch(`${apiUrl}/v1/users/${uid}/risk`, {
        headers: { authorization: `Bearer ${skPair.rawKey}` },
      });
      decisionLatencies.push(performance.now() - t0);
      if (!res.ok) {
        throw new Error(`Decision API failed during benchmark: ${String(res.status)}`);
      }
    }

    // 4. 10,000-event temporal graph replay benchmark
    const replayProject = await options.repos.projects.createProject({
      name: `Phase13 10k Replay ${crypto.randomUUID().slice(0, 8)}`,
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), options.encryptionKey),
    });
    try {
      // Seed 10,000 events directly into replayProject in PostgreSQL across 50 users, 100 sessions, 40 devices, 20 IPs, 30 resources
      const userIds: string[] = [];
      for (let u = 0; u < 50; u += 1) {
        const row = await options.repos.entities.upsertMonitoredUser({
          project_id: replayProject.id,
          external_uid: `replay-u-${String(u)}`,
          seen_at: new Date(baseMs),
        });
        userIds.push(row.id);
      }
      const devIds: string[] = [];
      const sessIds: string[] = [];
      for (let u = 0; u < 50; u += 1) {
        const uid = userIds[u] ?? '';
        const dev = await options.repos.entities.upsertDevice({
          project_id: replayProject.id,
          device_key: `replay-dev-${String(u)}`,
          user_id: uid,
          seen_at: new Date(baseMs),
        });
        devIds.push(dev.id);
        const sess = await options.repos.entities.upsertSession({
          project_id: replayProject.id,
          session_key: `replay-sess-${String(u)}`,
          user_id: uid,
          device_id: dev.id,
          started_at: new Date(baseMs),
        });
        sessIds.push(sess.id);
      }
      const ipIds: string[] = [];
      for (let k = 0; k < 20; k += 1) {
        const ip = await options.repos.entities.upsertIpEntity({
          project_id: replayProject.id,
          ip_hash: `replay-ip-${String(k)}`,
          country: 'IN',
          city: 'Pune',
          lat: 18.52,
          lon: 73.86,
          asn: 9829,
          isp: 'BSNL',
          seen_at: new Date(baseMs),
        });
        ipIds.push(ip.id);
      }
      const resIds: string[] = [];
      for (let r = 0; r < 30; r += 1) {
        const res = await options.repos.entities.upsertResource({
          project_id: replayProject.id,
          name: `course42/mod-${String(r)}`,
          sensitivity: 'normal',
          seen_at: new Date(baseMs),
        });
        resIds.push(res.id);
      }

      // Batch insert 10,000 events into Postgres + aggregate graph_edges for all 10,000 events
      const replayEventCount = 10_000;
      const chunkSize = 500;
      const edgeAccum = new Map<
        string,
        {
          relation:
            'MONITORS' | 'HAS_SESSION' | 'USES_DEVICE' | 'BOUND_TO_IP' | 'OBSERVED_AT' | 'ACCESSED';
          src_type: 'SERVER' | 'USER' | 'SESSION';
          src_id: string;
          dst_type: 'USER' | 'SESSION' | 'DEVICE' | 'IP' | 'RESOURCE';
          dst_id: string;
          first_seen: Date;
          last_seen: Date;
          count: number;
          event_ids: string[];
        }
      >();

      const bumpEdge = (
        relation:
          'MONITORS' | 'HAS_SESSION' | 'USES_DEVICE' | 'BOUND_TO_IP' | 'OBSERVED_AT' | 'ACCESSED',
        src_type: 'SERVER' | 'USER' | 'SESSION',
        src_id: string,
        dst_type: 'USER' | 'SESSION' | 'DEVICE' | 'IP' | 'RESOURCE',
        dst_id: string,
        ts: Date,
        evId: string,
      ) => {
        const key = `${relation}:${src_id}:${dst_id}`;
        const existing = edgeAccum.get(key);
        if (!existing) {
          edgeAccum.set(key, {
            relation,
            src_type,
            src_id,
            dst_type,
            dst_id,
            first_seen: ts,
            last_seen: ts,
            count: 1,
            event_ids: [evId],
          });
        } else {
          if (ts.getTime() < existing.first_seen.getTime()) existing.first_seen = ts;
          if (ts.getTime() > existing.last_seen.getTime()) existing.last_seen = ts;
          existing.count += 1;
          existing.event_ids.push(evId);
        }
      };

      for (let offset = 0; offset < replayEventCount; offset += chunkSize) {
        const values: unknown[] = [];
        const placeholders: string[] = [];
        for (let k = 0; k < chunkSize; k += 1) {
          const idx = offset + k;
          const uIdx = idx % 50;
          const uid = userIds[uIdx] ?? '';
          const did = devIds[uIdx] ?? '';
          const sid = sessIds[uIdx] ?? '';
          const ipId = ipIds[idx % 20] ?? '';
          const rid = resIds[idx % 30] ?? '';
          const rowId = crypto.randomUUID();
          const ts = new Date(baseMs + idx * 500);

          const base = k * 10;
          placeholders.push(
            `($${String(base + 1)}, $${String(base + 2)}, $${String(base + 3)}, 'resource_access', $${String(base + 4)}, $${String(base + 4)}, $${String(base + 5)}, $${String(base + 6)}, $${String(base + 7)}, $${String(base + 8)}, $${String(base + 9)}, 'ok', $${String(base + 10)})`,
          );
          values.push(rowId, replayProject.id, rowId, ts, uid, sid, did, ipId, rid, 'sdk');

          bumpEdge('MONITORS', 'SERVER', replayProject.id, 'USER', uid, ts, rowId);
          bumpEdge('HAS_SESSION', 'USER', uid, 'SESSION', sid, ts, rowId);
          bumpEdge('USES_DEVICE', 'USER', uid, 'DEVICE', did, ts, rowId);
          bumpEdge('BOUND_TO_IP', 'SESSION', sid, 'IP', ipId, ts, rowId);
          bumpEdge('OBSERVED_AT', 'USER', uid, 'IP', ipId, ts, rowId);
          bumpEdge('ACCESSED', 'SESSION', sid, 'RESOURCE', rid, ts, rowId);
        }

        await options.pool.query(
          `INSERT INTO events (id, project_id, event_id, type, ts, received_at, user_id, session_id, device_id, ip_id, resource_id, status, source)
           VALUES ${placeholders.join(', ')}`,
          values,
        );
      }

      for (const edge of edgeAccum.values()) {
        await options.pool.query(
          `INSERT INTO graph_edges (id, project_id, relation, src_type, src_id, dst_type, dst_id, first_seen, last_seen, count, event_ids)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
          [
            crypto.randomUUID(),
            replayProject.id,
            edge.relation,
            edge.src_type,
            edge.src_id,
            edge.dst_type,
            edge.dst_id,
            edge.first_seen,
            edge.last_seen,
            edge.count,
            edge.event_ids,
          ],
        );
      }

      const replayAt = new Date(baseMs + 5_000 * 500);
      const replayLatencies: number[] = [];
      let nodesCount = 0;
      let edgesCount = 0;
      for (let run = 0; run < 5; run += 1) {
        const t0 = performance.now();
        const snap = await graphService.getGraphAt(replayProject.id, replayAt);
        replayLatencies.push(performance.now() - t0);
        nodesCount = snap.nodes.length;
        edgesCount = snap.edges.length;
      }
      const replayStats = summarizeLatencies(replayLatencies);

      return {
        ingestion_events: totalIngest,
        ingestion_duration_ms: Math.round(ingestionDurationMs * 10) / 10,
        ingestion_events_per_sec: ingestionEventsPerSec,
        processing_events: procLatencies.length,
        processing_latency: summarizeLatencies(procLatencies),
        replay_events: replayEventCount,
        replay_10k_nodes: nodesCount,
        replay_10k_edges: edgesCount,
        replay_10k_mean_ms: replayStats.mean_ms,
        replay_10k_max_ms: replayStats.max_ms,
        decision_api_requests: decisionLatencies.length,
        decision_api_latency: summarizeLatencies(decisionLatencies),
      };
    } finally {
      await options.pool.query('DELETE FROM projects WHERE id = $1', [replayProject.id]);
    }
  } finally {
    await app.close();
    await options.pool.query('DELETE FROM projects WHERE id = $1', [project.id]);
  }
}

async function checkPublicDataset(explicitPath?: string): Promise<{
  downloaded: boolean;
  source: string;
  error: string | null;
  eventsConverted: number;
  alertsTriggered: number;
  note: string;
}> {
  if (explicitPath && fs.existsSync(explicitPath)) {
    const lines = fs.readFileSync(explicitPath, 'utf8').split(/\r?\n/);
    const converted = convertLanlAuthLines(lines.slice(0, 500));
    const repos = createInMemoryRepositories();
    const encKey = parseEncryptionKey(
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    );
    const project = await repos.projects.createProject({
      name: 'Public Dataset Eval',
      settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
      hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
    });
    const ingestion = new IngestionService({
      repos,
      geoResolver: new FixtureResolver(),
      encryptionKey: encKey,
      nowFn: () => new Date('2026-12-10T00:00:00.000Z'),
    });
    for (const item of converted.events) {
      await ingestion.ingestBatch({
        project,
        rawEvents: [item.event],
        clientIp: item.debugIp,
        userAgent: 'lanl-converter',
      });
    }
    const engine = new DetectionEngine(repos);
    const stored = await repos.events.listEvents(project.id, { limit: 5000 });
    for (const ev of stored) {
      await processStoredEvent(repos, project.id, ev.id);
      await engine.processEvent(ev);
    }
    const alerts = await repos.detection.listAlerts(project.id);
    return {
      downloaded: true,
      source: explicitPath,
      error: null,
      eventsConverted: converted.linesParsed,
      alertsTriggered: alerts.length,
      note: `Converted ${String(converted.linesParsed)} rows from ${explicitPath}; ${String(alerts.length)} alerts produced.`,
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, 5000);
    const res = await fetch('https://csr.lanl.gov/data/cyber1/auth.txt.gz', {
      method: 'HEAD',
      signal: controller.signal,
    });
    clearTimeout(timer);
    return {
      downloaded: false,
      source: 'https://csr.lanl.gov/data/cyber1/auth.txt.gz',
      error: `HTTP ${String(res.status)} (full multi-GB archive not auto-downloaded)`,
      eventsConverted: 0,
      alertsTriggered: 0,
      note: 'Pass a local slice via --public-dataset <path> to run convertLanlAuthLines.',
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      downloaded: false,
      source: 'https://csr.lanl.gov/data/cyber1/auth.txt.gz',
      error: msg,
      eventsConverted: 0,
      alertsTriggered: 0,
      note: 'Official LANL dataset host unreachable from this environment; no invented numbers substituted.',
    };
  }
}

function formatDetectorTable(summary: EvaluationSummary): string {
  const header =
    '| Signal / Detector | TP | FP | FN | Precision | Recall | F1 | Mean Delay (ms) | Max Delay (ms) |\n' +
    '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |';
  const rows = summary.per_detector.map(
    (d) =>
      `| \`${d.detector_or_signal}\` | ${String(d.tp)} | ${String(d.fp)} | ${String(d.fn)} | ${d.precision.toFixed(4)} | ${d.recall.toFixed(4)} | ${d.f1.toFixed(4)} | ${d.mean_delay_ms === null ? 'n/a' : String(d.mean_delay_ms)} | ${d.max_delay_ms === null ? 'n/a' : String(d.max_delay_ms)} |`,
  );
  return [header, ...rows].join('\n');
}

async function main(): Promise<void> {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(currentDir, '../../../..');
  const envPath = path.join(repoRoot, '.env');
  if (fs.existsSync(envPath)) {
    dotenv.config({ path: envPath });
  }

  const args = process.argv.slice(2);
  const pubIdx = args.indexOf('--public-dataset');
  const publicDatasetPath =
    pubIdx >= 0 ? args[pubIdx + 1] : process.env['WATCHTOWER_PUBLIC_DATASET'];

  const databaseUrl =
    process.env['DATABASE_URL'] ?? 'postgresql://watchtower:watchtower@localhost:5433/watchtower';
  const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
  const encKey = parseEncryptionKey(
    process.env['APP_ENCRYPTION_KEY'] ??
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  );

  const testSeeds = [101, 202, 303] as const;
  const fixedBaseMs = Date.parse('2026-12-10T10:00:00.000Z');
  const fixedNow = new Date(fixedBaseMs + 3_600_000);

  const mlDir = path.join(repoRoot, 'services/ml');
  const modelDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wt-eval-ml-'));

  const pool = new Pool({ connectionString: databaseUrl });
  const redis = new Redis(redisUrl);
  const repos = createPgRepositories(pool);

  const mlRuntime = await startTrainedMlService(mlDir, modelDir);

  try {
    const configs: readonly EvalConfigName[] = [
      'rules_only',
      'rules_baselines_graph',
      'full_hybrid',
    ];

    const configResults: Record<
      EvalConfigName,
      {
        aggregated: EvaluationSummary;
        latency: { mean_ms: number; p95_ms: number; p99_ms: number; max_ms: number };
        rulesOnlyActiveScope?: EvaluationSummary;
      }
    > = {} as Record<
      EvalConfigName,
      {
        aggregated: EvaluationSummary;
        latency: { mean_ms: number; p95_ms: number; p99_ms: number; max_ms: number };
        rulesOnlyActiveScope?: EvaluationSummary;
      }
    >;

    for (const cfg of configs) {
      const seedSummaries: EvaluationSummary[] = [];
      const rulesActiveScopeSummaries: EvaluationSummary[] = [];
      const allLatencies: number[] = [];

      for (const seed of testSeeds) {
        const suite = buildMixedEvaluationSuite(seed, fixedBaseMs);
        let mlClient: HttpMlScorerClient | undefined;
        if (cfg === 'full_hybrid') {
          // Train a fresh isolated ML model on separate training seed 901 (not test seeds)
          mlClient = new HttpMlScorerClient(mlRuntime.mlUrl, { timeoutMs: 2000 });
        }

        if (cfg === 'full_hybrid') {
          // Run full_hybrid with a known projectId so ML model is trained for that projectId
          const memRepos = createInMemoryRepositories();
          const proj = await memRepos.projects.createProject({
            name: `eval-ml-${String(seed)}`,
            settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
            hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
          });
          await trainMlForProject(mlRuntime.mlUrl, proj.id);

          const detectionEngine = new DetectionEngine(memRepos, createDefaultDetectors(), mlClient);
          const ingestionService = new IngestionService({
            repos: memRepos,
            geoResolver: new FixtureResolver(),
            encryptionKey: encKey,
            nowFn: () => fixedNow,
          });
          for (const tx of suite.transmissions) {
            await ingestionService.ingestBatch({
              project: proj,
              rawEvents: tx.events,
              clientIp: tx.debugIp,
              userAgent: tx.userAgent,
            });
          }
          const stored = await memRepos.events.listEvents(proj.id, { limit: 10_000 });
          for (const ev of stored) {
            const t0 = performance.now();
            await processStoredEvent(memRepos, proj.id, ev.id);
            await detectionEngine.processEvent(ev);
            allLatencies.push(performance.now() - t0);
          }
          const [alerts, users] = await Promise.all([
            memRepos.detection.listAlerts(proj.id),
            memRepos.entities.listMonitoredUsers(proj.id),
          ]);
          const userMap = new Map(users.map((u) => [u.id, u.external_uid]));
          const evaluatedAlerts: EvaluatedAlertRecord[] = alerts.map((a) => ({
            id: a.id,
            external_uid: a.user_id ? (userMap.get(a.user_id) ?? null) : null,
            rule_or_detector: a.rule_or_detector,
            severity: a.severity,
            signals: [...new Set(a.reasons.map((r) => r.signal))],
            created_at: a.created_at.toISOString(),
          }));
          seedSummaries.push(
            evaluateAlertsAgainstLabels({
              labels: suite.labels,
              alerts: evaluatedAlerts,
              benignEventShare: suite.benignEventShare,
            }),
          );
        } else {
          const { summary, eventLatenciesMs } = await runSuiteAgainstConfig({
            suite,
            configName: cfg,
            encryptionKey: encKey,
            nowDate: fixedNow,
          });
          seedSummaries.push(summary);
          allLatencies.push(...eventLatenciesMs);

          if (cfg === 'rules_only') {
            // Also compute active-rule-only recall for R1-R5 targets specifically
            const memRepos = createInMemoryRepositories();
            const proj = await memRepos.projects.createProject({
              name: `eval-rscope-${String(seed)}`,
              settings: structuredClone(DEFAULT_PROJECT_SETTINGS),
              hmac_secret_encrypted: encryptSecret(generateProjectHmacSecret(), encKey),
            });
            const eng = new DetectionEngine(memRepos, createPhase5Rules());
            const ing = new IngestionService({
              repos: memRepos,
              geoResolver: new FixtureResolver(),
              encryptionKey: encKey,
              nowFn: () => fixedNow,
            });
            for (const tx of suite.transmissions) {
              await ing.ingestBatch({
                project: proj,
                rawEvents: tx.events,
                clientIp: tx.debugIp,
                userAgent: tx.userAgent,
              });
            }
            const stored = await memRepos.events.listEvents(proj.id, { limit: 10_000 });
            for (const ev of stored) {
              await processStoredEvent(memRepos, proj.id, ev.id);
              await eng.processEvent(ev);
            }
            const [alerts, users] = await Promise.all([
              memRepos.detection.listAlerts(proj.id),
              memRepos.entities.listMonitoredUsers(proj.id),
            ]);
            const userMap = new Map(users.map((u) => [u.id, u.external_uid]));
            rulesActiveScopeSummaries.push(
              evaluateAlertsAgainstLabels({
                labels: suite.labels,
                alerts: alerts.map((a) => ({
                  id: a.id,
                  external_uid: a.user_id ? (userMap.get(a.user_id) ?? null) : null,
                  rule_or_detector: a.rule_or_detector,
                  severity: a.severity,
                  signals: [...new Set(a.reasons.map((r) => r.signal))],
                  created_at: a.created_at.toISOString(),
                })),
                benignEventShare: suite.benignEventShare,
                activeSignalsForConfig: RULES_ONLY_SIGNALS,
              }),
            );
          }
        }
      }

      configResults[cfg] = {
        aggregated: aggregateSeedSummaries(seedSummaries),
        latency: summarizeLatencies(allLatencies),
        ...(cfg === 'rules_only'
          ? { rulesOnlyActiveScope: aggregateSeedSummaries(rulesActiveScopeSummaries) }
          : {}),
      };
    }

    const perf = await runPerformanceBenchmarks({ repos, pool, redis, encryptionKey: encKey });
    const publicDs = await checkPublicDataset(publicDatasetPath);

    const cpus = os.cpus();
    const pgVerRes = await pool.query('SHOW server_version');
    const pgVersion =
      (pgVerRes.rows[0] as { server_version?: string } | undefined)?.server_version ?? 'unknown';
    const redisInfo = await redis.info('server');
    const redisVerMatch = /redis_version:([^\r\n]+)/.exec(redisInfo);
    const redisVersion = redisVerMatch?.[1]?.trim() ?? 'unknown';

    const machineSpec = {
      platform: `${os.platform()} ${os.release()} (${os.arch()})`,
      cpu: cpus[0]?.model ?? 'unknown',
      cores: cpus.length,
      ram_gb: Math.round((os.totalmem() / 1024 ** 3) * 10) / 10,
      node: process.version,
      postgres: pgVersion,
      redis: redisVersion,
    };

    const reportLines: string[] = [
      '# Watchtower Evaluation Report (Phase 13)',
      '',
      `Generated: ${new Date().toISOString()}`,
      '',
      '## 1. Methodology & Honesty Notes',
      '',
      '- **Test seeds:** `101`, `202`, `303` (distinct from ML training seed `901` and unit-test seeds `1`, `7`, `42`, `99`). No thresholds were tuned on the test seeds.',
      '- **Traffic mix:** Each seed executes 16 `normal_day` batches + 3 hard negatives (`benign_two_devices_home`, `benign_travel`, `benign_forgotten_password`) + all 13 attack scenarios (`brute_force`, `compromise_chain`, `rapid_logins`, `multi_ip`, `burst`, `impossible_travel`, `new_country`, `credential_stuffing`, `account_sharing`, `device_hopping`, `scraping_realtime_exceeded`, `sequential_sweep`, `bot_user_agent`).',
      `- **Benign event share:** ${(configResults.rules_baselines_graph.aggregated.benign_event_share * 100).toFixed(1)}% benign events (target >= 70%).`,
      '- **Honesty disclosure:** Simulated attack scenarios follow the detector specifications in `PRD.md` Section 9, so high recall on matching scenarios reflects specification conformance rather than generalization to unseen real-world attacker tactics. False positives on benign traffic (e.g., `ml_anomaly` or `sequence_surprise` on normal sessions) are reported unmodified below.',
      '',
      '## 2. Reproduce Commands',
      '',
      '```bash',
      'npm run eval',
      '# Optional with a local LANL auth.txt slice:',
      'npm run eval -- --public-dataset path/to/lanl-auth-slice.txt',
      '```',
      '',
      '## 3. Configuration Comparison (Aggregated Across 3 Test Seeds)',
      '',
      '| Configuration | TP | FP | FN | Precision | Recall | F1 | Hard-Negative CRITICAL Alerts | Mean Proc Latency (ms) | p99 Proc Latency (ms) |',
      '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |',
      ...configs.map((cfg) => {
        const r = configResults[cfg];
        const o = r.aggregated.overall;
        return `| \`${cfg}\` | ${String(o.tp)} | ${String(o.fp)} | ${String(o.fn)} | ${o.precision.toFixed(4)} | ${o.recall.toFixed(4)} | ${o.f1.toFixed(4)} | ${String(r.aggregated.hard_negative_critical_alerts)} | ${String(r.latency.mean_ms)} | ${String(r.latency.p99_ms)} |`;
      }),
      '',
      ...(configResults.rules_only.rulesOnlyActiveScope
        ? [
            `> Note: When \`rules_only\` is scored strictly against its 5 target rules (R1–R5), TP=${String(configResults.rules_only.rulesOnlyActiveScope.overall.tp)}, FP=${String(configResults.rules_only.rulesOnlyActiveScope.overall.fp)}, FN=${String(configResults.rules_only.rulesOnlyActiveScope.overall.fn)}, Precision=${configResults.rules_only.rulesOnlyActiveScope.overall.precision.toFixed(4)}, Recall=${configResults.rules_only.rulesOnlyActiveScope.overall.recall.toFixed(4)}, F1=${configResults.rules_only.rulesOnlyActiveScope.overall.f1.toFixed(4)}. On the full 13-attack suite, it misses the 8 content-protection, baseline, and graph attack classes.`,
            '',
          ]
        : []),
      '### 3.1 Per-Detector Breakdown (`rules_only`)',
      '',
      formatDetectorTable(configResults.rules_only.aggregated),
      '',
      '### 3.2 Per-Detector Breakdown (`rules_baselines_graph`)',
      '',
      formatDetectorTable(configResults.rules_baselines_graph.aggregated),
      '',
      '### 3.3 Per-Detector Breakdown (`full_hybrid` with Isolation Forest & Markov Sequence Model)',
      '',
      formatDetectorTable(configResults.full_hybrid.aggregated),
      '',
      '## 4. Performance Benchmarks (PostgreSQL + Redis + Fastify)',
      '',
      '| Metric | Measured Value | Target |',
      '| --- | --- | --- |',
      `| Sustained Ingestion Throughput (${String(perf.ingestion_events)} events, 20x50 batches) | ${String(perf.ingestion_events_per_sec)} events/sec (${String(perf.ingestion_duration_ms)} ms) | Sustained HTTP -> PostgreSQL |`,
      `| Per-Event Processing Latency (${String(perf.processing_events)} events, PostgreSQL) | mean ${String(perf.processing_latency.mean_ms)} ms, p95 ${String(perf.processing_latency.p95_ms)} ms, p99 ${String(perf.processing_latency.p99_ms)} ms | Recorded |`,
      `| Temporal Graph Replay (10,000 events, mid-timeline) | mean ${String(perf.replay_10k_mean_ms)} ms, max ${String(perf.replay_10k_max_ms)} ms (${String(perf.replay_10k_nodes)} nodes, ${String(perf.replay_10k_edges)} edges) | Fast interactive replay |`,
      `| Decision API Latency (\`GET /v1/users/:uid/risk\`, ${String(perf.decision_api_requests)} requests) | mean ${String(perf.decision_api_latency.mean_ms)} ms, p95 ${String(perf.decision_api_latency.p95_ms)} ms, p99 ${String(perf.decision_api_latency.p99_ms)} ms | < 100 ms |`,
      '',
      '## 5. Machine Specification',
      '',
      `- **OS:** ${machineSpec.platform}`,
      `- **CPU:** ${machineSpec.cpu} (${String(machineSpec.cores)} logical cores)`,
      `- **RAM:** ${String(machineSpec.ram_gb)} GB`,
      `- **Node.js:** ${machineSpec.node}`,
      `- **PostgreSQL:** ${machineSpec.postgres}`,
      `- **Redis:** ${machineSpec.redis}`,
      '',
      '## 6. Public Authentication Dataset (LANL / CERT)',
      '',
      `- **Source checked:** \`${publicDs.source}\``,
      `- **Downloaded:** ${publicDs.downloaded ? 'Yes' : 'No'}`,
      ...(publicDs.error ? [`- **Download error:** \`${publicDs.error}\``] : []),
      `- **Events converted:** ${String(publicDs.eventsConverted)}`,
      `- **Alerts triggered:** ${String(publicDs.alertsTriggered)}`,
      `- **Notes:** ${publicDs.note}`,
      '',
    ];

    const reportPath = path.join(repoRoot, 'docs/evaluation-report.md');
    fs.writeFileSync(reportPath, reportLines.join('\n'), 'utf8');

    console.log(
      JSON.stringify(
        {
          reportPath: 'docs/evaluation-report.md',
          configs: {
            rules_only: configResults.rules_only.aggregated.overall,
            rules_baselines_graph: configResults.rules_baselines_graph.aggregated.overall,
            full_hybrid: configResults.full_hybrid.aggregated.overall,
          },
          perf,
          publicDataset: publicDs,
        },
        null,
        2,
      ),
    );
  } finally {
    await mlRuntime.close();
    await redis.quit();
    await pool.end();
    fs.rmSync(modelDir, { recursive: true, force: true });
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  main().catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  });
}
