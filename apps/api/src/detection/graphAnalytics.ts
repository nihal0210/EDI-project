import type { RepositoryRegistry } from '../db/index.js';
import type { CandidateSignal, Detector, DetectorContext } from './types.js';

const TWENTY_FOUR_HOURS_MS = 86_400_000;

export interface BlastRadiusEvidence {
  resources: string[];
  devices: string[];
  ips: string[];
}

/**
 * G3: Computes resources, devices, and IPs reachable from `userId` within 2 hops over the last 24 hours.
 */
export async function computeBlastRadiusEvidence(
  repos: RepositoryRegistry,
  projectId: string,
  userId: string,
  asOf: Date,
): Promise<BlastRadiusEvidence> {
  const cutoffMs = asOf.getTime() - TWENTY_FOUR_HOURS_MS;
  const allEdges = await repos.graph.listEdges(projectId, { at: asOf });
  const recentEdges = allEdges.filter((e) => e.last_seen.getTime() >= cutoffMs);

  const visited = new Map<string, Set<string>>();
  visited.set('USER', new Set([userId]));

  // 2-hop BFS traversal over graph edges
  for (let hop = 0; hop < 2; hop += 1) {
    const newVisited: Array<{ type: string; id: string }> = [];
    for (const edge of recentEdges) {
      const srcKnown = visited.get(edge.src_type)?.has(edge.src_id) ?? false;
      const dstKnown = visited.get(edge.dst_type)?.has(edge.dst_id) ?? false;

      if (srcKnown && !dstKnown) {
        newVisited.push({ type: edge.dst_type, id: edge.dst_id });
      }
      if (dstKnown && !srcKnown) {
        newVisited.push({ type: edge.src_type, id: edge.src_id });
      }
    }
    for (const item of newVisited) {
      let set = visited.get(item.type);
      if (!set) {
        set = new Set<string>();
        visited.set(item.type, set);
      }
      set.add(item.id);
    }
  }

  const [resources, devices, ips] = await Promise.all([
    repos.entities.listResources(projectId),
    repos.entities.listDevices(projectId),
    repos.entities.listIpEntities(projectId),
  ]);

  const resSet = visited.get('RESOURCE') ?? new Set<string>();
  const devSet = visited.get('DEVICE') ?? new Set<string>();
  const ipSet = visited.get('IP') ?? new Set<string>();

  return {
    resources: resources.filter((r) => resSet.has(r.id)).map((r) => r.name),
    devices: devices.filter((d) => devSet.has(d.id)).map((d) => d.device_key),
    ips: ips
      .filter((ip) => ipSet.has(ip.id))
      .map((ip) => (ip.city ? `${ip.city} (${ip.ip_hash.slice(0, 8)})` : ip.ip_hash.slice(0, 8))),
  };
}

export class GraphAnalyticsDetector implements Detector {
  public readonly name = 'graph_analytics';

  public async evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> {
    const { event, settings } = ctx;
    const cfg = settings.thresholds.graph;
    const signals: CandidateSignal[] = [];

    // G1: credential_stuffing (>= 5 distinct identifiers failed on one ip_id in 10 minutes)
    if (event.type === 'login_failed' && event.ip_id) {
      const ipEvents = await ctx.listIpEventsInWindow(event.ip_id, cfg.g1_window_seconds, event.ts);
      const distinctIdentifiers = new Set<string>();
      const targetedUserIds = new Set<string>();

      for (const ev of ipEvents) {
        if (ev.type !== 'login_failed') continue;
        const idHash = ev.meta?.['identifier_hash'];
        if (typeof idHash === 'string' && idHash.trim().length > 0) {
          distinctIdentifiers.add(`hash:${idHash.trim()}`);
        } else if (ev.user_id) {
          distinctIdentifiers.add(`uid:${ev.user_id}`);
        }
        if (ev.user_id) {
          targetedUserIds.add(ev.user_id);
        }
      }

      if (distinctIdentifiers.size >= cfg.g1_min_identifiers) {
        signals.push({
          detector: 'graph_g1',
          signal_type: 'credential_stuffing',
          probability: cfg.g1_ip_prob,
          entity_type: 'IP',
          entity_id: event.ip_id,
          target_user_id: null,
          suppress_seconds: cfg.g1_window_seconds,
          evidence: {
            ip_id: event.ip_id,
            distinct_identifiers: distinctIdentifiers.size,
            targeted_users: [...targetedUserIds],
            window_seconds: cfg.g1_window_seconds,
          },
          summary: `Credential stuffing: IP targeted ${String(distinctIdentifiers.size)} distinct accounts in ${String(Math.round(cfg.g1_window_seconds / 60))} minutes`,
        });

        for (const targetUid of targetedUserIds) {
          signals.push({
            detector: 'graph_g1',
            signal_type: 'credential_stuffing',
            probability: cfg.g1_user_prob,
            entity_type: 'USER',
            entity_id: targetUid,
            target_user_id: targetUid,
            suppress_seconds: cfg.g1_window_seconds,
            evidence: {
              ip_id: event.ip_id,
              distinct_identifiers: distinctIdentifiers.size,
            },
            summary: `User targeted in IP credential stuffing attack (${String(distinctIdentifiers.size)} accounts tried)`,
          });
        }
      }
    }

    // G2: fan_out (user touches >= 20 distinct resources in 5 minutes)
    if (
      event.user_id &&
      event.resource_id &&
      (event.type === 'resource_access' ||
        event.type === 'content_play' ||
        event.type === 'segment_request')
    ) {
      const userEvents = await ctx.listUserEventsInWindow(cfg.g2_window_seconds, event.ts);
      const distinctResources = new Set<string>();
      for (const ev of userEvents) {
        if (ev.resource_id) distinctResources.add(ev.resource_id);
      }

      if (distinctResources.size >= cfg.g2_min_resources) {
        signals.push({
          detector: 'graph_g2',
          signal_type: 'fan_out',
          probability: cfg.g2_prob,
          suppress_seconds: 300,
          evidence: {
            distinct_resources: distinctResources.size,
            threshold: cfg.g2_min_resources,
            window_seconds: cfg.g2_window_seconds,
          },
          summary: `High resource fan-out: accessed ${String(distinctResources.size)} distinct resources in ${String(Math.round(cfg.g2_window_seconds / 60))} minutes`,
        });
      }
    }

    return signals;
  }
}
