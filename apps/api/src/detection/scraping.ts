import type { CandidateSignal, Detector, DetectorContext } from './types.js';

const THIRTY_DAYS_SECONDS = 30 * 24 * 60 * 60;
const BYTES_PER_MB = 1024 * 1024;

function readPositiveNumber(meta: Record<string, unknown> | null, key: string): number | null {
  if (!meta) return null;
  const val = meta[key];
  return typeof val === 'number' && Number.isFinite(val) && val > 0 ? val : null;
}

function readNonNegativeNumber(meta: Record<string, unknown> | null, key: string): number | null {
  if (!meta) return null;
  const val = meta[key];
  return typeof val === 'number' && Number.isFinite(val) && val >= 0 ? val : null;
}

function topLevelPathPrefix(name: string): string {
  const cleaned = name.trim().replace(/^\/+/, '');
  const slashIdx = cleaned.indexOf('/');
  return slashIdx >= 0 ? cleaned.slice(0, slashIdx) : cleaned;
}

function percentile95(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return sorted[idx] ?? 0;
}

export class ScrapingDetector implements Detector {
  public readonly name = 'scraping';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    const { event, settings } = ctx;
    const cfg = settings.thresholds.scraping;
    const signals: CandidateSignal[] = [];

    // S3: automation_user_agent (not applied to source === 'extension')
    if (event.source !== 'extension') {
      const candidates: string[] = [];
      const metaUa = event.meta?.['user_agent'];
      if (typeof metaUa === 'string' && metaUa.trim().length > 0) {
        candidates.push(metaUa);
      }
      if (event.device_id) {
        const device = await ctx.getDevice(event.device_id);
        if (device?.ua_browser) candidates.push(device.ua_browser);
      }

      const matchedPattern = cfg.s3_automation_user_agents.find((pattern) => {
        const needle = pattern.toLowerCase();
        return candidates.some((ua) => ua.toLowerCase().includes(needle));
      });

      if (matchedPattern) {
        signals.push({
          detector: 'scraping_s3',
          signal_type: 'automation_user_agent',
          probability: cfg.s3_prob,
          suppress_seconds: 300,
          evidence: {
            matched_pattern: matchedPattern,
            user_agents: candidates,
            source: event.source,
          },
          summary: `Automation user agent detected matching "${matchedPattern}"`,
        });
      }
    }

    if (!event.user_id) {
      return signals;
    }

    const nowMs = event.ts.getTime();

    // S1: faster_than_realtime (2 consecutive 60s windows exceeding s1_max_speed_ratio)
    const segSeconds = readPositiveNumber(event.meta, 'segment_seconds');
    if (
      segSeconds !== null &&
      event.session_id &&
      event.resource_id &&
      (event.type === 'segment_request' ||
        event.type === 'content_play' ||
        event.type === 'heartbeat')
    ) {
      const windowSec = cfg.s1_window_seconds;
      const consecutive = cfg.s1_consecutive_windows;
      const totalLookbackSec = windowSec * consecutive;
      const windowEvents = await ctx.listUserEventsInWindow(totalLookbackSec, event.ts);

      const ratios: number[] = [];
      for (let w = 0; w < consecutive; w += 1) {
        const wEnd = nowMs - w * windowSec * 1000;
        const wStart = wEnd - windowSec * 1000;
        let mediaSecSum = 0;

        for (const ev of windowEvents) {
          if (ev.session_id !== event.session_id || ev.resource_id !== event.resource_id) continue;
          const t = ev.ts.getTime();
          if (t > wStart && t <= wEnd) {
            mediaSecSum += readPositiveNumber(ev.meta, 'segment_seconds') ?? 0;
          }
        }
        ratios.push(mediaSecSum / windowSec);
      }

      if (ratios.every((r) => r > cfg.s1_max_speed_ratio)) {
        signals.push({
          detector: 'scraping_s1',
          signal_type: 'faster_than_realtime',
          probability: cfg.s1_prob,
          suppress_seconds: 300,
          evidence: {
            ratios,
            threshold_ratio: cfg.s1_max_speed_ratio,
            window_seconds: windowSec,
            resource_id: event.resource_id,
          },
          summary: `Content segments requested at ${ratios[0]?.toFixed(1) ?? '>3.0'}x realtime speed across ${String(consecutive)} consecutive windows`,
        });
      }
    }

    // S2: sequential_sweep (>= 30 distinct resources under same top-level path in 10 min)
    if (
      event.resource_id &&
      (event.type === 'resource_access' ||
        event.type === 'content_play' ||
        event.type === 'segment_request')
    ) {
      const currentRes = await ctx.getResource(event.resource_id);
      if (currentRes) {
        const prefix = topLevelPathPrefix(currentRes.name);
        const s2Events = await ctx.listUserEventsInWindow(cfg.s2_window_seconds, event.ts);
        const distinctResourceIds = new Set<string>();

        for (const ev of s2Events) {
          if (!ev.resource_id) continue;
          const res = await ctx.getResource(ev.resource_id);
          if (res && topLevelPathPrefix(res.name) === prefix) {
            distinctResourceIds.add(res.id);
          }
        }

        if (distinctResourceIds.size >= cfg.s2_distinct_resources) {
          signals.push({
            detector: 'scraping_s2',
            signal_type: 'sequential_sweep',
            probability: cfg.s2_prob,
            suppress_seconds: 300,
            evidence: {
              prefix,
              distinct_resources: distinctResourceIds.size,
              threshold: cfg.s2_distinct_resources,
              window_seconds: cfg.s2_window_seconds,
            },
            summary: `User accessed ${String(distinctResourceIds.size)} distinct resources under "${prefix}/" within ${String(Math.round(cfg.s2_window_seconds / 60))} minutes`,
          });
        }
      }
    }

    // S4: seek_sweep (stretch): position jumps span >= 80% of duration in < 20% wall-clock duration
    const posSec = readNonNegativeNumber(event.meta, 'position_seconds');
    const durSec = readPositiveNumber(event.meta, 'duration_seconds');
    if (posSec !== null && durSec !== null && event.session_id && event.resource_id) {
      const recentEvents = await ctx.listUserEventsInWindow(Math.ceil(durSec), event.ts);
      const matching = recentEvents.filter(
        (ev) =>
          ev.session_id === event.session_id &&
          ev.resource_id === event.resource_id &&
          readNonNegativeNumber(ev.meta, 'position_seconds') !== null,
      );

      if (matching.length >= 3) {
        const positions = matching
          .map((ev) => readNonNegativeNumber(ev.meta, 'position_seconds'))
          .filter((p): p is number => p !== null);
        const minPos = Math.min(...positions);
        const maxPos = Math.max(...positions);
        const coveredRatio = (maxPos - minPos) / durSec;
        const firstTs = matching[0]?.ts.getTime() ?? nowMs;
        const lastTs = matching[matching.length - 1]?.ts.getTime() ?? nowMs;
        const elapsedSec = Math.max(1, (lastTs - firstTs) / 1000);
        const elapsedRatio = elapsedSec / durSec;

        if (coveredRatio >= 0.8 && elapsedRatio < cfg.s4_max_duration_ratio) {
          signals.push({
            detector: 'scraping_s4',
            signal_type: 'seek_sweep',
            probability: cfg.s4_prob,
            suppress_seconds: 300,
            evidence: {
              covered_ratio: Math.round(coveredRatio * 100) / 100,
              elapsed_ratio: Math.round(elapsedRatio * 100) / 100,
              duration_seconds: durSec,
            },
            summary: `Seek sweep covered ${String(Math.round(coveredRatio * 100))}% of media duration in ${String(Math.round(elapsedSec))}s`,
          });
        }
      }
    }

    // S5: download_volume (> 5x user's 95th percentile AND > 200 MB in 10 minutes)
    const eventBytes = readPositiveNumber(event.meta, 'bytes');
    if (
      eventBytes !== null &&
      (event.type === 'segment_request' || event.type === 'resource_access')
    ) {
      const winSec = cfg.s5_window_seconds;
      const winMs = winSec * 1000;
      const eventsInWindow = await ctx.listUserEventsInWindow(winSec, event.ts);
      let currentBytes = 0;
      for (const ev of eventsInWindow) {
        currentBytes += readPositiveNumber(ev.meta, 'bytes') ?? 0;
      }

      const minBytes = cfg.s5_min_bytes_mb * BYTES_PER_MB;
      if (currentBytes > minBytes) {
        const historyEvents = await ctx.listUserEventsInWindow(THIRTY_DAYS_SECONDS, event.ts);
        const cutoffCurWindow = nowMs - winMs;
        const bucketTotals = new Map<number, number>();
        for (const ev of historyEvents) {
          if (ev.ts.getTime() >= cutoffCurWindow) continue;
          const b = readPositiveNumber(ev.meta, 'bytes');
          if (!b) continue;
          const bucket = Math.floor(ev.ts.getTime() / winMs);
          bucketTotals.set(bucket, (bucketTotals.get(bucket) ?? 0) + b);
        }

        const priorVolumes = [...bucketTotals.values()];
        const baselineP95 = priorVolumes.length > 0 ? percentile95(priorVolumes) : 0;

        if (baselineP95 > 0 && currentBytes > cfg.s5_percentile_multiplier * baselineP95) {
          signals.push({
            detector: 'scraping_s5',
            signal_type: 'download_volume',
            probability: cfg.s5_prob,
            suppress_seconds: 600,
            evidence: {
              current_bytes: currentBytes,
              baseline_p95_bytes: baselineP95,
              multiplier: cfg.s5_percentile_multiplier,
              min_bytes_mb: cfg.s5_min_bytes_mb,
            },
            summary: `10-minute download volume (${String(Math.round(currentBytes / BYTES_PER_MB))} MB) exceeded ${String(cfg.s5_percentile_multiplier)}x user's p95 baseline`,
          });
        }
      }
    }

    return signals;
  }
}
