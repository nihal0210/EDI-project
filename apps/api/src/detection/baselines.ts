import type { BaselineRow, EventRow, RepositoryRegistry } from '../db/index.js';
import { haversineDistanceKm } from './accountSharing.js';
import type { CandidateSignal, Detector, DetectorContext } from './types.js';

export const BEHAVIOUR_BASELINE_FEATURE = 'behaviour_profile';
const HOUR_FORGETTING_FACTOR = 0.99;
const MAX_MINUTE_BUCKETS = 120;
const TWENTY_FOUR_HOURS_SECONDS = 86_400;

export interface BehaviourBaselineStats {
  hour_histogram: number[];
  countries: string[];
  device_keys: string[];
  asns: number[];
  distinct_days: string[];
  event_count: number;
  minute_counts: Record<string, number>;
  median_rate: number;
  mad_rate: number;
}

export function createEmptyBaselineStats(): BehaviourBaselineStats {
  return {
    hour_histogram: new Array<number>(24).fill(0),
    countries: [],
    device_keys: [],
    asns: [],
    distinct_days: [],
    event_count: 0,
    minute_counts: {},
    median_rate: 0,
    mad_rate: 0,
  };
}

export function parseBaselineStats(row: BaselineRow | null): BehaviourBaselineStats {
  if (!row) return createEmptyBaselineStats();
  const s = row.stats;
  const rawHours = Array.isArray(s['hour_histogram'])
    ? (s['hour_histogram'] as unknown[]).map((v) =>
        typeof v === 'number' && Number.isFinite(v) ? v : 0,
      )
    : [];
  const hourHistogram = Array.from({ length: 24 }, (_, idx) => rawHours[idx] ?? 0);

  return {
    hour_histogram: hourHistogram,
    countries: Array.isArray(s['countries'])
      ? (s['countries'] as unknown[]).filter((v): v is string => typeof v === 'string')
      : [],
    device_keys: Array.isArray(s['device_keys'])
      ? (s['device_keys'] as unknown[]).filter((v): v is string => typeof v === 'string')
      : [],
    asns: Array.isArray(s['asns'])
      ? (s['asns'] as unknown[]).filter(
          (v): v is number => typeof v === 'number' && Number.isFinite(v),
        )
      : [],
    distinct_days: Array.isArray(s['distinct_days'])
      ? (s['distinct_days'] as unknown[]).filter((v): v is string => typeof v === 'string')
      : [],
    event_count:
      typeof s['event_count'] === 'number' && Number.isFinite(s['event_count'])
        ? s['event_count']
        : 0,
    minute_counts:
      typeof s['minute_counts'] === 'object' && s['minute_counts'] !== null
        ? Object.fromEntries(
            Object.entries(s['minute_counts'] as Record<string, unknown>).filter(
              (entry): entry is [string, number] =>
                typeof entry[1] === 'number' && Number.isFinite(entry[1]),
            ),
          )
        : {},
    median_rate:
      typeof s['median_rate'] === 'number' && Number.isFinite(s['median_rate'])
        ? s['median_rate']
        : 0,
    mad_rate:
      typeof s['mad_rate'] === 'number' && Number.isFinite(s['mad_rate']) ? s['mad_rate'] : 0,
  };
}

export function computeMedian(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid] ?? 0;
  }
  return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
}

export function computeMedianAndMad(values: readonly number[]): { median: number; mad: number } {
  if (values.length === 0) return { median: 0, mad: 0 };
  const median = computeMedian(values);
  const deviations = values.map((v) => Math.abs(v - median));
  const mad = computeMedian(deviations);
  return { median, mad };
}

/**
 * Computes robust z-score using MAD (1.4826 * MAD) while safely handling MAD === 0 without division by zero.
 */
export function computeRobustZScore(value: number, median: number, mad: number): number {
  if (value <= median) return 0;
  const scale = mad > 0 ? 1.4826 * mad : 1.4826;
  return (value - median) / scale;
}

export function isBaselineActive(
  stats: BehaviourBaselineStats,
  minEvents: number,
  minDays: number,
): boolean {
  return stats.event_count >= minEvents && stats.distinct_days.length >= minDays;
}

function addUnique<T>(list: readonly T[], value: T | null | undefined, maxLen = 200): T[] {
  if (value === null || value === undefined) return [...list];
  if (list.includes(value)) return [...list];
  const next = [...list, value];
  return next.length > maxLen ? next.slice(next.length - maxLen) : next;
}

export function mergeEventIntoBaselineStats(
  prev: BehaviourBaselineStats,
  input: {
    ts: Date;
    country?: string | null;
    asn?: number | null;
    deviceKey?: string | null;
  },
): BehaviourBaselineStats {
  const hour = input.ts.getUTCHours();
  const nextHours = prev.hour_histogram.map((v) => v * HOUR_FORGETTING_FACTOR);
  nextHours[hour] = (nextHours[hour] ?? 0) + 1;

  const dayKey = input.ts.toISOString().slice(0, 10);
  const minuteKey = input.ts.toISOString().slice(0, 16);

  const nextMinutes: Record<string, number> = {
    ...prev.minute_counts,
    [minuteKey]: (prev.minute_counts[minuteKey] ?? 0) + 1,
  };
  const minuteKeys = Object.keys(nextMinutes).sort();
  if (minuteKeys.length > MAX_MINUTE_BUCKETS) {
    for (const dropKey of minuteKeys.slice(0, minuteKeys.length - MAX_MINUTE_BUCKETS)) {
      Reflect.deleteProperty(nextMinutes, dropKey);
    }
  }

  const { median, mad } = computeMedianAndMad(Object.values(nextMinutes));

  return {
    hour_histogram: nextHours,
    countries: addUnique(prev.countries, input.country),
    device_keys: addUnique(prev.device_keys, input.deviceKey),
    asns: addUnique(prev.asns, input.asn),
    distinct_days: addUnique(prev.distinct_days, dayKey, 365),
    event_count: prev.event_count + 1,
    minute_counts: nextMinutes,
    median_rate: median,
    mad_rate: mad,
  };
}

const lockQueues = new Map<string, Promise<void>>();

async function withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = lockQueues.get(key) ?? Promise.resolve();
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const chained = previous.then(() => gate);
  lockQueues.set(key, chained);

  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (lockQueues.get(key) === chained) {
      lockQueues.delete(key);
    }
  }
}

export async function updateBaselinesForEvent(
  repos: RepositoryRegistry,
  projectId: string,
  event: EventRow,
): Promise<void> {
  const [ip, device] = await Promise.all([
    event.ip_id
      ? repos.entities
          .listIpEntities(projectId)
          .then((list) => list.find((item) => item.id === event.ip_id) ?? null)
      : Promise.resolve(null),
    event.user_id && event.device_id
      ? repos.entities
          .listDevicesByUser(projectId, event.user_id)
          .then((list) => list.find((d) => d.id === event.device_id) ?? null)
      : Promise.resolve(null),
  ]);

  const payload = {
    ts: event.ts,
    country: ip?.country ?? null,
    asn: ip?.asn ?? null,
    deviceKey: device?.device_key ?? null,
  };

  if (event.user_id) {
    const userId = event.user_id;
    await withLock(`user:${projectId}:${userId}`, async () => {
      const existingUser = await repos.detection.getBaseline(
        projectId,
        userId,
        BEHAVIOUR_BASELINE_FEATURE,
      );
      const nextUserStats = mergeEventIntoBaselineStats(parseBaselineStats(existingUser), payload);
      await repos.detection.upsertBaseline({
        project_id: projectId,
        user_id: userId,
        feature_name: BEHAVIOUR_BASELINE_FEATURE,
        stats: nextUserStats as unknown as Record<string, unknown>,
        updated_at: event.ts,
      });
    });
  }

  await withLock(`project:${projectId}`, async () => {
    const existingProject = await repos.detection.getBaseline(
      projectId,
      null,
      BEHAVIOUR_BASELINE_FEATURE,
    );
    const nextProjectStats = mergeEventIntoBaselineStats(
      parseBaselineStats(existingProject),
      payload,
    );
    await repos.detection.upsertBaseline({
      project_id: projectId,
      user_id: null,
      feature_name: BEHAVIOUR_BASELINE_FEATURE,
      stats: nextProjectStats as unknown as Record<string, unknown>,
      updated_at: event.ts,
    });
  });
}

export class BaselineDetector implements Detector {
  public readonly name = 'baselines';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    const { event, settings } = ctx;
    if (!event.user_id) return [];

    const cfg = settings.thresholds.baselines;
    const signals: CandidateSignal[] = [];

    const [userBaselineRow, projectBaselineRow, ipEntity, deviceEntity, userDevices] =
      await Promise.all([
        ctx.getBaseline(event.user_id, BEHAVIOUR_BASELINE_FEATURE),
        ctx.getBaseline(null, BEHAVIOUR_BASELINE_FEATURE),
        event.ip_id ? ctx.getIpEntity(event.ip_id) : Promise.resolve(null),
        event.device_id ? ctx.getDevice(event.device_id) : Promise.resolve(null),
        ctx.listUserDevices(),
      ]);

    const userStats = parseBaselineStats(userBaselineRow);
    const projectStats = parseBaselineStats(projectBaselineRow);
    const userActive = isBaselineActive(userStats, cfg.min_events, cfg.min_days);
    const projectActive = isBaselineActive(projectStats, cfg.min_events, cfg.min_days);
    const activeBaseline = userActive ? userStats : projectActive ? projectStats : null;

    // B1: new_country on login_success
    if (
      event.type === 'login_success' &&
      ipEntity?.country &&
      activeBaseline &&
      activeBaseline.countries.length > 0 &&
      !activeBaseline.countries.includes(ipEntity.country)
    ) {
      signals.push({
        detector: 'baseline_b1',
        signal_type: 'new_country',
        probability: cfg.b1_new_country_prob,
        suppress_seconds: 3600,
        evidence: {
          country: ipEntity.country,
          known_countries: activeBaseline.countries,
          baseline_scope: userActive ? 'user' : 'project_fallback',
        },
        summary: `Login from country "${ipEntity.country}" not in ${userActive ? 'user' : 'project'} baseline`,
      });
    }

    // B2: new_device for users with >= b2_min_devices known devices
    if (deviceEntity && activeBaseline) {
      const knownKeys = new Set(
        userActive ? userStats.device_keys : userDevices.map((d) => d.device_key),
      );
      // Exclude current event's device if it has only just been inserted before baseline update
      if (
        userStats.device_keys.length >= cfg.b2_min_devices &&
        !userStats.device_keys.includes(deviceEntity.device_key)
      ) {
        signals.push({
          detector: 'baseline_b2',
          signal_type: 'new_device',
          probability: cfg.b2_new_device_prob,
          suppress_seconds: 3600,
          evidence: {
            device_key: deviceEntity.device_key,
            known_device_count: knownKeys.size,
          },
          summary: `New device "${deviceEntity.device_key}" seen for user with ${String(userStats.device_keys.length)} known devices`,
        });
      }
    }

    // B3: impossible_travel (>= 300 km and speed > 800 km/h)
    if (ipEntity && ipEntity.lat !== null && ipEntity.lon !== null) {
      const recentEvents = await ctx.listUserEventsInWindow(TWENTY_FOUR_HOURS_SECONDS, event.ts);
      const ipById = await ctx.listProjectIps();
      const nowMs = event.ts.getTime();

      for (let i = recentEvents.length - 1; i >= 0; i -= 1) {
        const prev = recentEvents[i];
        if (!prev || prev.id === event.id || !prev.ip_id) continue;
        const elapsedMs = nowMs - prev.ts.getTime();
        if (elapsedMs <= 0) continue;

        const prevIp = ipById.get(prev.ip_id);
        if (!prevIp || prevIp.lat === null || prevIp.lon === null) continue;

        const distanceKm = haversineDistanceKm(prevIp.lat, prevIp.lon, ipEntity.lat, ipEntity.lon);
        const elapsedHours = elapsedMs / 3_600_000;
        const speedKmh = distanceKm / elapsedHours;

        if (distanceKm >= cfg.b3_min_distance_km && speedKmh > cfg.b3_max_speed_kmh) {
          signals.push({
            detector: 'baseline_b3',
            signal_type: 'impossible_travel',
            probability: cfg.b3_impossible_travel_prob,
            suppress_seconds: 3600,
            evidence: {
              from_city: prevIp.city,
              to_city: ipEntity.city,
              distance_km: Math.round(distanceKm),
              elapsed_minutes: Math.round(elapsedMs / 60_000),
              speed_kmh: Math.round(speedKmh),
            },
            summary: `Impossible travel: ${prevIp.city ?? 'unknown'} to ${ipEntity.city ?? 'unknown'} (${String(Math.round(distanceKm))} km at ${String(Math.round(speedKmh))} km/h)`,
          });
          break;
        }
      }
    }

    // B4: unusual_hour (< 2% hour share with >= 30 baseline events)
    if (activeBaseline && activeBaseline.event_count >= cfg.b4_min_events) {
      const totalWeight = activeBaseline.hour_histogram.reduce((a, b) => a + b, 0);
      if (totalWeight > 0) {
        const hour = event.ts.getUTCHours();
        const share = (activeBaseline.hour_histogram[hour] ?? 0) / totalWeight;
        if (share < cfg.b4_max_hour_share) {
          signals.push({
            detector: 'baseline_b4',
            signal_type: 'unusual_hour',
            probability: cfg.b4_unusual_hour_prob,
            suppress_seconds: 3600,
            evidence: {
              utc_hour: hour,
              hour_share: Math.round(share * 10_000) / 10_000,
              baseline_events: activeBaseline.event_count,
            },
            summary: `Activity at ${String(hour).padStart(2, '0')}:00 UTC represents ${(share * 100).toFixed(1)}% of historical activity`,
          });
        }
      }
    }

    // B5: rate_anomaly (robust z-score > 3.5 with >= 10 events in minute)
    if (activeBaseline && Object.keys(activeBaseline.minute_counts).length > 0) {
      const recent1m = await ctx.listUserEventsInWindow(60, event.ts);
      const countInMinute = recent1m.length;
      if (countInMinute >= cfg.b5_min_events_per_minute) {
        const z = computeRobustZScore(
          countInMinute,
          activeBaseline.median_rate,
          activeBaseline.mad_rate,
        );
        if (z > cfg.b5_min_z_score) {
          const prob = Math.min(0.6, 0.2 + 0.1 * (z - cfg.b5_min_z_score));
          signals.push({
            detector: 'baseline_b5',
            signal_type: 'rate_anomaly',
            probability: Math.round(prob * 10_000) / 10_000,
            suppress_seconds: 300,
            evidence: {
              events_in_minute: countInMinute,
              median_rate: activeBaseline.median_rate,
              mad_rate: activeBaseline.mad_rate,
              robust_z: Math.round(z * 100) / 100,
            },
            summary: `Activity rate ${String(countInMinute)} events/min deviates from baseline (robust z=${z.toFixed(2)})`,
          });
        }
      }
    }

    return signals;
  }
}
