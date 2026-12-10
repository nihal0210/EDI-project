import type { CandidateSignal, Detector, DetectorContext } from './types.js';

export function computeShannonEntropy(counts: readonly number[]): number {
  const total = counts.reduce((acc, c) => acc + c, 0);
  if (total <= 0) return 0;
  let entropy = 0;
  for (const count of counts) {
    if (count <= 0) continue;
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 10000) / 10000;
}

export class RuleR1RepeatedFailedLogins implements Detector {
  public readonly name = 'rule_r1';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    if (ctx.event.type !== 'login_failed' || !ctx.event.user_id) {
      return [];
    }
    const cfg = ctx.settings.thresholds.r1_repeated_failed_logins;
    const events = await ctx.listUserEventsInWindow(cfg.window_seconds);
    const failedLogins = events.filter((e) => e.type === 'login_failed');

    if (failedLogins.length < cfg.count) {
      return [];
    }

    return [
      {
        detector: this.name,
        signal_type: 'repeated_failed_logins',
        probability: cfg.probability,
        suppress_seconds: cfg.suppress_seconds,
        evidence: {
          count: failedLogins.length,
          threshold: cfg.count,
          window_seconds: cfg.window_seconds,
          event_ids: failedLogins.map((e) => e.id),
        },
        summary: `${String(failedLogins.length)} failed logins within ${String(cfg.window_seconds)}s (threshold ${String(cfg.count)})`,
      },
    ];
  }
}

export class RuleR2ConcurrentSessions implements Detector {
  public readonly name = 'rule_r2';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    if (ctx.event.type !== 'login_success' || !ctx.event.user_id) {
      return [];
    }
    const cfg = ctx.settings.thresholds.r2_concurrent_sessions;
    const events = await ctx.listUserEventsInWindow(cfg.window_seconds);
    const distinctSessions = new Set<string>();
    for (const ev of events) {
      if (ev.type === 'login_success' && ev.session_id) {
        distinctSessions.add(ev.session_id);
      }
    }

    if (distinctSessions.size < cfg.count) {
      return [];
    }

    return [
      {
        detector: this.name,
        signal_type: 'concurrent_sessions',
        probability: cfg.probability,
        suppress_seconds: cfg.suppress_seconds,
        evidence: {
          distinct_sessions: distinctSessions.size,
          threshold: cfg.count,
          window_seconds: cfg.window_seconds,
          session_ids: [...distinctSessions],
        },
        summary: `${String(distinctSessions.size)} concurrent login sessions within ${String(cfg.window_seconds)}s`,
      },
    ];
  }
}

export class RuleR3MultipleSourceIps implements Detector {
  public readonly name = 'rule_r3';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    if (!ctx.event.user_id || !ctx.event.ip_id) {
      return [];
    }
    const cfg = ctx.settings.thresholds.r3_multiple_source_ips;
    const events = await ctx.listUserEventsInWindow(cfg.window_seconds);
    const ipCounts = new Map<string, number>();

    for (const ev of events) {
      if (!ev.ip_id) continue;
      const ipEntity = await ctx.getIpEntity(ev.ip_id);
      const key = ipEntity?.ip_hash ?? ev.ip_id;
      ipCounts.set(key, (ipCounts.get(key) ?? 0) + 1);
    }

    if (ipCounts.size < cfg.count) {
      return [];
    }

    const shannonEntropy = computeShannonEntropy([...ipCounts.values()]);
    return [
      {
        detector: this.name,
        signal_type: 'multiple_source_ips',
        probability: cfg.probability,
        suppress_seconds: cfg.suppress_seconds,
        evidence: {
          distinct_ips: ipCounts.size,
          threshold: cfg.count,
          window_seconds: cfg.window_seconds,
          shannon_entropy: shannonEntropy,
        },
        summary: `${String(ipCounts.size)} distinct source IPs in ${String(cfg.window_seconds)}s (entropy ${String(shannonEntropy)})`,
      },
    ];
  }
}

export class RuleR4CompromiseChain implements Detector {
  public readonly name = 'rule_r4';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    if (ctx.event.type !== 'resource_access' || !ctx.event.user_id || !ctx.event.resource_id) {
      return [];
    }
    const isSensitive = await ctx.isResourceSensitive(ctx.event.resource_id);
    if (!isSensitive) {
      return [];
    }

    const cfg = ctx.settings.thresholds.r4_compromise_chain;
    const events = await ctx.listUserEventsInWindow(cfg.window_seconds);
    const sorted = [...events].sort((a, b) => a.ts.getTime() - b.ts.getTime());

    const failedIdx = sorted.findIndex((e) => e.type === 'login_failed' && e.id !== ctx.event.id);
    if (failedIdx === -1) return [];

    const successIdx = sorted.findIndex(
      (e, idx) => idx > failedIdx && e.type === 'login_success' && e.id !== ctx.event.id,
    );
    if (successIdx === -1) return [];

    const firstFailed = sorted[failedIdx];
    const loginSuccess = sorted[successIdx];
    if (!firstFailed || !loginSuccess) return [];

    if (ctx.event.ts.getTime() < loginSuccess.ts.getTime()) {
      return [];
    }

    const resource = await ctx.getResource(ctx.event.resource_id);
    return [
      {
        detector: this.name,
        signal_type: 'compromise_chain',
        probability: cfg.probability,
        suppress_seconds: cfg.suppress_seconds,
        evidence: {
          failed_event_id: firstFailed.id,
          login_event_id: loginSuccess.id,
          access_event_id: ctx.event.id,
          resource: resource?.name ?? ctx.event.resource_id,
          span_seconds: Math.round((ctx.event.ts.getTime() - firstFailed.ts.getTime()) / 1000),
          window_seconds: cfg.window_seconds,
        },
        summary: `Compromise chain: login_failed -> login_success -> sensitive resource (${resource?.name ?? ctx.event.resource_id})`,
      },
    ];
  }
}

export class RuleR5RequestBurst implements Detector {
  public readonly name = 'rule_r5';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    if (ctx.event.type === 'heartbeat' || !ctx.event.user_id) {
      return [];
    }
    const cfg = ctx.settings.thresholds.r5_request_burst;
    const events = await ctx.listUserEventsInWindow(cfg.window_seconds);
    const nonHeartbeats = events.filter((e) => e.type !== 'heartbeat');

    if (nonHeartbeats.length < cfg.count) {
      return [];
    }

    return [
      {
        detector: this.name,
        signal_type: 'request_burst',
        probability: cfg.probability,
        suppress_seconds: cfg.suppress_seconds,
        evidence: {
          count: nonHeartbeats.length,
          threshold: cfg.count,
          window_seconds: cfg.window_seconds,
        },
        summary: `${String(nonHeartbeats.length)} non-heartbeat events within ${String(cfg.window_seconds)}s`,
      },
    ];
  }
}

export function createPhase5Rules(): Detector[] {
  return [
    new RuleR1RepeatedFailedLogins(),
    new RuleR2ConcurrentSessions(),
    new RuleR3MultipleSourceIps(),
    new RuleR4CompromiseChain(),
    new RuleR5RequestBurst(),
  ];
}
