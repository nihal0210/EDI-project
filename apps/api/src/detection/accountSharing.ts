import type { DeviceRow, EventRow, IpEntityRow, SessionRow } from '../db/index.js';
import type { CandidateSignal, Detector, DetectorContext } from './types.js';

const ONE_MINUTE_MS = 60_000;
const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
const FOURTEEN_DAYS_SECONDS = 14 * 24 * 60 * 60;
const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

export interface AccountSharingFeatures {
  f_sim_far: number;
  f_devices: number;
  f_offhome: number;
  f_churn: number;
  f_clusters: number;
}

export interface AccountSharingComputation {
  sharing_score: number;
  features: AccountSharingFeatures;
  involved_devices: string[];
  involved_sessions: string[];
}

export function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(1, value));
}

export function haversineDistanceKm(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number,
): number {
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const rKm = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return rKm * c;
}

/**
 * Computes normalized base-2 Jensen-Shannon distance in [0, 1] between two 24-bin hour histograms.
 */
export function jensenShannonDistance24(
  countsA: readonly number[],
  countsB: readonly number[],
): number {
  const totalA = countsA.reduce((acc, v) => acc + v, 0);
  const totalB = countsB.reduce((acc, v) => acc + v, 0);
  if (totalA === 0 || totalB === 0) return 0;

  let jsd = 0;
  for (let h = 0; h < 24; h += 1) {
    const p = (countsA[h] ?? 0) / totalA;
    const q = (countsB[h] ?? 0) / totalB;
    const m = 0.5 * (p + q);
    if (p > 0 && m > 0) {
      jsd += 0.5 * p * Math.log2(p / m);
    }
    if (q > 0 && m > 0) {
      jsd += 0.5 * q * Math.log2(q / m);
    }
  }
  return Math.sqrt(Math.max(0, Math.min(1, jsd)));
}

function networkKey(ip: IpEntityRow | undefined): string | null {
  if (!ip) return null;
  if (ip.asn === null && !ip.city) return null;
  return `${ip.asn !== null ? String(ip.asn) : 'none'}:${ip.city ?? 'unknown'}`;
}

export function computeAccountSharingScore(
  features: AccountSharingFeatures,
  weights: {
    sim_far: number;
    devices: number;
    offhome: number;
    churn: number;
    clusters: number;
  },
): number {
  const product =
    (1 - weights.sim_far * features.f_sim_far) *
    (1 - weights.devices * features.f_devices) *
    (1 - weights.offhome * features.f_offhome) *
    (1 - weights.churn * features.f_churn) *
    (1 - weights.clusters * features.f_clusters);
  return Math.round(clamp01(1 - product) * 1e6) / 1e6;
}

export function evaluateAccountSharingFeatures(input: {
  asOf: Date;
  currentEvent: EventRow;
  devices: readonly DeviceRow[];
  sessions: readonly SessionRow[];
  events14d: readonly EventRow[];
  ipById: ReadonlyMap<string, IpEntityRow>;
  weights: {
    sim_far: number;
    devices: number;
    offhome: number;
    churn: number;
    clusters: number;
  };
}): AccountSharingComputation {
  const asOfMs = input.asOf.getTime();
  const simCutoffMs = asOfMs - ONE_MINUTE_MS;
  const devicesCutoffMs = asOfMs - THIRTY_DAYS_MS;
  const churnCutoffMs = asOfMs - SEVEN_DAYS_MS;

  // Map latest known IP per session from events + current event
  const latestIpBySession = new Map<string, IpEntityRow>();
  for (const ev of input.events14d) {
    if (!ev.session_id || !ev.ip_id) continue;
    const ip = input.ipById.get(ev.ip_id);
    if (ip) latestIpBySession.set(ev.session_id, ip);
  }
  if (input.currentEvent.session_id && input.currentEvent.ip_id) {
    const curIp = input.ipById.get(input.currentEvent.ip_id);
    if (curIp) latestIpBySession.set(input.currentEvent.session_id, curIp);
  }

  // f_sim_far: sessions with a heartbeat in the last 60s on different devices
  const recentHeartbeatSessions = input.sessions.filter((s) => {
    if (!s.device_id) return false;
    const isCurrentHb =
      input.currentEvent.type === 'heartbeat' && input.currentEvent.session_id === s.id;
    const hbTime = isCurrentHb
      ? Math.max(asOfMs, s.last_heartbeat_at?.getTime() ?? 0)
      : (s.last_heartbeat_at?.getTime() ?? -1);
    return hbTime >= simCutoffMs && hbTime <= asOfMs;
  });

  let fSimFar = 0;
  const involvedDevices = new Set<string>();
  const involvedSessions = new Set<string>();

  for (let i = 0; i < recentHeartbeatSessions.length; i += 1) {
    for (let j = i + 1; j < recentHeartbeatSessions.length; j += 1) {
      const sA = recentHeartbeatSessions[i];
      const sB = recentHeartbeatSessions[j];
      if (!sA || !sB || !sA.device_id || !sB.device_id) continue;
      if (sA.device_id === sB.device_id) continue;

      const ipA = latestIpBySession.get(sA.id);
      const ipB = latestIpBySession.get(sB.id);
      if (!ipA || !ipB) continue;

      let pairScore = 0;
      const diffCountry = Boolean(ipA.country && ipB.country && ipA.country !== ipB.country);
      const hasCoords =
        ipA.lat !== null && ipA.lon !== null && ipB.lat !== null && ipB.lon !== null;
      const distKm = hasCoords
        ? haversineDistanceKm(
            ipA.lat as number,
            ipA.lon as number,
            ipB.lat as number,
            ipB.lon as number,
          )
        : 0;

      if (diffCountry || distKm >= 100) {
        pairScore = 1.0;
      } else if (
        ipA.city &&
        ipB.city &&
        ipA.city === ipB.city &&
        ipA.asn !== null &&
        ipB.asn !== null &&
        ipA.asn !== ipB.asn
      ) {
        pairScore = 0.5;
      }

      if (pairScore > 0) {
        fSimFar = Math.max(fSimFar, pairScore);
        involvedDevices.add(sA.device_id);
        involvedDevices.add(sB.device_id);
        involvedSessions.add(sA.id);
        involvedSessions.add(sB.id);
      }
    }
  }

  // f_devices: distinct devices active in last 30 days
  const active30dDevices = input.devices.filter(
    (d) => d.last_seen.getTime() >= devicesCutoffMs && d.first_seen.getTime() <= asOfMs,
  );
  const fDevices = clamp01((active30dDevices.length - 3) / 5);

  // f_churn: new devices in last 7 days divided by 4, capped at 1
  const new7dDevices = input.devices.filter(
    (d) => d.first_seen.getTime() >= churnCutoffMs && d.first_seen.getTime() <= asOfMs,
  );
  const fChurn = clamp01(new7dDevices.length / 4);

  // f_offhome & f_clusters: 14-day sessions grouped by (ASN, city)
  const sessions14d = input.sessions.filter(
    (s) =>
      s.started_at.getTime() >= asOfMs - FOURTEEN_DAYS_SECONDS * 1000 &&
      s.started_at.getTime() <= asOfMs,
  );

  const netCounts = new Map<string, number>();
  for (const sess of sessions14d) {
    const key = networkKey(latestIpBySession.get(sess.id));
    if (key) {
      netCounts.set(key, (netCounts.get(key) ?? 0) + 1);
    }
  }

  const topTwoNets = new Set(
    [...netCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 2)
      .map(([k]) => k),
  );

  let fOffhome = 0;
  if (sessions14d.length >= 10 && topTwoNets.size > 0) {
    let offhomeCount = 0;
    for (const sess of sessions14d) {
      const key = networkKey(latestIpBySession.get(sess.id));
      if (!key || !topTwoNets.has(key)) {
        offhomeCount += 1;
      }
    }
    const share = offhomeCount / sessions14d.length;
    fOffhome = clamp01((share - 0.2) / 0.6);
  }

  // f_clusters: compare hour-of-day distributions between home sessions and off-home sessions
  let fClusters = 0;
  if (topTwoNets.size > 0 && input.events14d.length > 0) {
    const homeHours = new Array<number>(24).fill(0);
    const otherHours = new Array<number>(24).fill(0);
    let otherTotal = 0;
    let homeTotal = 0;

    for (const ev of input.events14d) {
      const ip = ev.ip_id ? input.ipById.get(ev.ip_id) : undefined;
      const key = networkKey(ip);
      if (!key) continue;
      const hour = ev.ts.getUTCHours();
      if (topTwoNets.has(key)) {
        homeHours[hour] = (homeHours[hour] ?? 0) + 1;
        homeTotal += 1;
      } else {
        otherHours[hour] = (otherHours[hour] ?? 0) + 1;
        otherTotal += 1;
      }
    }

    if (homeTotal > 0 && otherTotal > 0 && jensenShannonDistance24(homeHours, otherHours) > 0.5) {
      fClusters = 1;
    }
  }

  if (involvedDevices.size === 0 && (fDevices > 0 || fChurn > 0 || fOffhome > 0)) {
    for (const d of active30dDevices) involvedDevices.add(d.id);
    for (const s of sessions14d.slice(0, 10)) involvedSessions.add(s.id);
  }

  const features: AccountSharingFeatures = {
    f_sim_far: fSimFar,
    f_devices: fDevices,
    f_offhome: fOffhome,
    f_churn: fChurn,
    f_clusters: fClusters,
  };

  const sharingScore = computeAccountSharingScore(features, input.weights);

  return {
    sharing_score: sharingScore,
    features,
    involved_devices: [...involvedDevices],
    involved_sessions: [...involvedSessions],
  };
}

export class AccountSharingDetector implements Detector {
  public readonly name = 'account_sharing';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    const { event, settings } = ctx;
    if (!event.user_id) return [];

    const cfg = settings.thresholds.account_sharing;
    const signals: CandidateSignal[] = [];
    const devices = await ctx.listUserDevices();

    // Device limit check (Section 9.4)
    if (cfg.device_limit !== null && devices.length > cfg.device_limit) {
      signals.push({
        detector: this.name,
        signal_type: 'device_limit_exceeded',
        probability: cfg.device_limit_prob,
        suppress_seconds: cfg.suppress_seconds,
        evidence: {
          device_count: devices.length,
          device_limit: cfg.device_limit,
          device_ids: devices.map((d) => d.id),
        },
        summary: `User registered ${String(devices.length)} devices exceeding project limit of ${String(cfg.device_limit)}`,
      });
    }

    if (
      event.type !== 'heartbeat' &&
      event.type !== 'content_play' &&
      event.type !== 'login_success'
    ) {
      return signals;
    }

    const [sessions, events14d, ipById] = await Promise.all([
      ctx.listUserSessions(),
      ctx.listUserEventsInWindow(FOURTEEN_DAYS_SECONDS, event.ts),
      ctx.listProjectIps(),
    ]);

    const result = evaluateAccountSharingFeatures({
      asOf: event.ts,
      currentEvent: event,
      devices,
      sessions,
      events14d,
      ipById,
      weights: cfg.weights,
    });

    if (result.sharing_score >= cfg.min_score) {
      signals.push({
        detector: this.name,
        signal_type: 'account_sharing_suspected',
        probability: result.sharing_score,
        suppress_seconds: cfg.suppress_seconds,
        reemit_if_delta_at_least: cfg.delta_reemit,
        evidence: {
          sharing_score: result.sharing_score,
          features: result.features,
          involved_devices: result.involved_devices,
          involved_sessions: result.involved_sessions,
        },
        summary: `Suspected account sharing (score ${String(Math.round(result.sharing_score * 100))}%: simultaneous_far=${String(result.features.f_sim_far)}, devices=${result.features.f_devices.toFixed(2)}, offhome=${result.features.f_offhome.toFixed(2)}, churn=${result.features.f_churn.toFixed(2)})`,
      });
    }

    return signals;
  }
}
