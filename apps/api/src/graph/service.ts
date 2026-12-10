import type { EntityType, RelationType, RiskStatus } from '@watchtower/shared';
import type { AlertRow, GraphEdgeRow, RepositoryRegistry } from '../db/index.js';

export const GRAPH_NODE_CAP = 300;

export interface GraphNode {
  id: string;
  type: EntityType;
  label: string;
  first_seen: string;
  risk?: number;
  status?: RiskStatus;
  meta: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  relation: RelationType;
  source: string;
  target: string;
  first_seen: string;
  last_seen: string;
  count: number;
}

export interface GraphSnapshot {
  as_of: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  alerts: AlertRow[];
  truncated: boolean;
}

export interface GraphFilterOptions {
  at?: Date;
  from?: Date;
  to?: Date;
  user?: string;
  min_risk?: number;
  entity_types?: EntityType[];
  expand?: string;
  depth?: number;
  limit?: number;
}

function mapEdge(row: GraphEdgeRow): GraphEdge {
  return {
    id: row.id,
    relation: row.relation,
    source: row.src_id,
    target: row.dst_id,
    first_seen: row.first_seen.toISOString(),
    last_seen: row.last_seen.toISOString(),
    count: row.count,
  };
}

function expandBfs(
  seedIds: ReadonlySet<string>,
  edges: readonly GraphEdgeRow[],
  maxDepth: number,
): Set<string> {
  const visited = new Set<string>(seedIds);
  let frontier = new Set<string>(seedIds);

  for (let hop = 0; hop < maxDepth && frontier.size > 0; hop += 1) {
    const next = new Set<string>();
    for (const edge of edges) {
      if (frontier.has(edge.src_id) && !visited.has(edge.dst_id)) {
        visited.add(edge.dst_id);
        next.add(edge.dst_id);
      }
      if (frontier.has(edge.dst_id) && !visited.has(edge.src_id)) {
        visited.add(edge.src_id);
        next.add(edge.src_id);
      }
    }
    frontier = next;
  }

  return visited;
}

export class GraphService {
  public constructor(private readonly repos: RepositoryRegistry) {}

  private async loadNodesAndEdgesAt(
    projectId: string,
    at?: Date,
  ): Promise<{
    nodesById: Map<string, GraphNode>;
    edges: GraphEdgeRow[];
    alerts: AlertRow[];
  }> {
    const [project, users, devices, sessions, ips, resources, edges, alerts, snapshots] =
      await Promise.all([
        this.repos.projects.getProjectById(projectId),
        this.repos.entities.listMonitoredUsers(projectId),
        this.repos.entities.listDevices(projectId),
        this.repos.entities.listSessions(projectId),
        this.repos.entities.listIpEntities(projectId),
        this.repos.entities.listResources(projectId),
        this.repos.graph.listEdges(projectId, at ? { at } : undefined),
        this.repos.detection.listAlerts(projectId, at ? { at } : undefined),
        this.repos.detection.listLatestRiskSnapshotsAt(
          projectId,
          at ?? new Date('9999-12-31T23:59:59.999Z'),
        ),
      ]);

    const snapshotByUser = new Map(snapshots.map((s) => [s.user_id, s]));
    const nodesById = new Map<string, GraphNode>();
    const atMs = at ? at.getTime() : Number.POSITIVE_INFINITY;

    const monitorEdges = edges.filter((e) => e.relation === 'MONITORS');
    if (project && monitorEdges.length > 0) {
      const earliestMonitor = monitorEdges.reduce(
        (min, e) => (e.first_seen.getTime() < min.getTime() ? e.first_seen : min),
        monitorEdges[0]?.first_seen ?? project.created_at,
      );
      if (earliestMonitor.getTime() <= atMs) {
        nodesById.set(project.id, {
          id: project.id,
          type: 'SERVER',
          label: project.name,
          first_seen: earliestMonitor.toISOString(),
          meta: {},
        });
      }
    }

    for (const user of users) {
      if (user.first_seen.getTime() > atMs) continue;
      const snap = snapshotByUser.get(user.id);
      nodesById.set(user.id, {
        id: user.id,
        type: 'USER',
        label: user.external_uid,
        first_seen: user.first_seen.toISOString(),
        risk: snap ? snap.score : 0,
        status: snap ? snap.status : 'ACTIVE',
        meta: { external_uid: user.external_uid },
      });
    }

    for (const session of sessions) {
      if (session.started_at.getTime() > atMs) continue;
      nodesById.set(session.id, {
        id: session.id,
        type: 'SESSION',
        label: session.session_key.slice(0, 12),
        first_seen: session.started_at.toISOString(),
        meta: {
          session_key: session.session_key,
          user_id: session.user_id,
          device_id: session.device_id,
        },
      });
    }

    for (const device of devices) {
      if (device.first_seen.getTime() > atMs) continue;
      nodesById.set(device.id, {
        id: device.id,
        type: 'DEVICE',
        label: device.ua_browser
          ? `${device.ua_browser}${device.ua_os ? ` / ${device.ua_os}` : ''}`
          : device.device_key.slice(0, 12),
        first_seen: device.first_seen.toISOString(),
        meta: {
          device_key: device.device_key,
          ua_browser: device.ua_browser,
          ua_os: device.ua_os,
          ua_device_class: device.ua_device_class,
        },
      });
    }

    for (const ip of ips) {
      if (ip.first_seen.getTime() > atMs) continue;
      nodesById.set(ip.id, {
        id: ip.id,
        type: 'IP',
        label: ip.city
          ? `${ip.city}${ip.country ? `, ${ip.country}` : ''}`
          : ip.ip_hash.slice(0, 10),
        first_seen: ip.first_seen.toISOString(),
        meta: {
          ip_hash: ip.ip_hash,
          country: ip.country,
          city: ip.city,
          lat: ip.lat,
          lon: ip.lon,
          asn: ip.asn,
          isp: ip.isp,
        },
      });
    }

    for (const resource of resources) {
      if (resource.first_seen.getTime() > atMs) continue;
      nodesById.set(resource.id, {
        id: resource.id,
        type: 'RESOURCE',
        label: resource.name,
        first_seen: resource.first_seen.toISOString(),
        meta: { sensitivity: resource.sensitivity },
      });
    }

    const validEdges = edges.filter((e) => nodesById.has(e.src_id) && nodesById.has(e.dst_id));
    return { nodesById, edges: validEdges, alerts };
  }

  /**
   * Returns a point-in-time graph snapshot at `at` (FR-GRA-3).
   * Strictly satisfies the prefix property: for T1 <= T2, nodes(T1) ⊆ nodes(T2) and edges(T1) ⊆ edges(T2).
   */
  public async getGraphAt(
    projectId: string,
    at: Date,
    limit: number = GRAPH_NODE_CAP,
  ): Promise<GraphSnapshot> {
    const cap = Math.min(Math.max(1, limit), GRAPH_NODE_CAP);
    const { nodesById, edges, alerts } = await this.loadNodesAndEdgesAt(projectId, at);

    const sortedNodes = [...nodesById.values()].sort((a, b) => {
      const diff = Date.parse(a.first_seen) - Date.parse(b.first_seen);
      return diff !== 0 ? diff : a.id.localeCompare(b.id);
    });

    const truncated = sortedNodes.length > cap;
    const keptNodes = sortedNodes.slice(0, cap);
    const keptNodeIds = new Set(keptNodes.map((n) => n.id));
    const keptEdges = edges
      .filter((e) => keptNodeIds.has(e.src_id) && keptNodeIds.has(e.dst_id))
      .map(mapEdge);

    return {
      as_of: at.toISOString(),
      nodes: keptNodes,
      edges: keptEdges,
      alerts,
      truncated,
    };
  }

  /**
   * Queries the graph with optional time range, user, risk, entity-type, and BFS neighbourhood expansion filters (FR-GRA-4).
   */
  public async getGraph(
    projectId: string,
    filters: GraphFilterOptions = {},
  ): Promise<GraphSnapshot> {
    const cap = Math.min(Math.max(1, filters.limit ?? GRAPH_NODE_CAP), GRAPH_NODE_CAP);
    const {
      nodesById,
      edges: rawEdges,
      alerts,
    } = await this.loadNodesAndEdgesAt(projectId, filters.at);

    const rangeEdges = rawEdges.filter((e) => {
      if (filters.from && e.last_seen.getTime() < filters.from.getTime()) return false;
      if (filters.to && e.first_seen.getTime() > filters.to.getTime()) return false;
      return true;
    });

    let selectedIds: Set<string> | null = null;
    const hasSeedFilters =
      filters.user !== undefined || filters.min_risk !== undefined || filters.expand !== undefined;

    if (hasSeedFilters) {
      const seeds = new Set<string>();
      if (filters.expand && nodesById.has(filters.expand)) {
        seeds.add(filters.expand);
      }

      for (const node of nodesById.values()) {
        if (node.type !== 'USER') continue;
        const matchesUser =
          filters.user === undefined || node.id === filters.user || node.label === filters.user;
        const matchesRisk = filters.min_risk === undefined || (node.risk ?? 0) >= filters.min_risk;

        if (filters.user !== undefined && filters.min_risk !== undefined) {
          if (matchesUser && matchesRisk) seeds.add(node.id);
        } else if (filters.user !== undefined && matchesUser) {
          seeds.add(node.id);
        } else if (filters.min_risk !== undefined && matchesRisk) {
          seeds.add(node.id);
        }
      }

      const depth = Math.max(0, Math.min(filters.depth ?? (filters.expand ? 1 : 2), 5));
      selectedIds = expandBfs(seeds, rangeEdges, depth);
    } else if (filters.from || filters.to) {
      selectedIds = new Set<string>();
      for (const e of rangeEdges) {
        selectedIds.add(e.src_id);
        selectedIds.add(e.dst_id);
      }
    }

    const allowedTypes = filters.entity_types ? new Set(filters.entity_types) : null;
    let candidateNodes = [...nodesById.values()].filter((node) => {
      if (selectedIds && !selectedIds.has(node.id)) return false;
      if (allowedTypes && !allowedTypes.has(node.type)) return false;
      return true;
    });

    candidateNodes.sort((a, b) => {
      const riskDiff = (b.risk ?? -1) - (a.risk ?? -1);
      if (riskDiff !== 0) return riskDiff;
      return Date.parse(b.first_seen) - Date.parse(a.first_seen);
    });

    const truncated = candidateNodes.length > cap;
    candidateNodes = candidateNodes.slice(0, cap);
    const keptIds = new Set(candidateNodes.map((n) => n.id));
    const keptEdges = rangeEdges
      .filter((e) => keptIds.has(e.src_id) && keptIds.has(e.dst_id))
      .map(mapEdge);

    return {
      as_of: (filters.at ?? new Date()).toISOString(),
      nodes: candidateNodes,
      edges: keptEdges,
      alerts,
      truncated,
    };
  }
}
