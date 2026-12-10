import type { EntityType, ProjectSettings } from '@watchtower/shared';
import type {
  BaselineRow,
  DeviceRow,
  EventRow,
  IpEntityRow,
  RepositoryRegistry,
  ResourceRow,
  SessionRow,
} from '../db/index.js';

export interface CandidateSignal {
  detector: string;
  signal_type: string;
  probability: number;
  entity_type?: EntityType;
  entity_id?: string | null;
  target_user_id?: string | null;
  evidence: Record<string, unknown>;
  suppress_seconds: number;
  reemit_if_delta_at_least?: number;
  summary: string;
}

export interface DetectorContext {
  projectId: string;
  event: EventRow;
  settings: ProjectSettings;
  now: Date;
  listUserEventsInWindow(windowSeconds: number, asOf?: Date): Promise<EventRow[]>;
  listIpEventsInWindow(ipId: string, windowSeconds: number, asOf?: Date): Promise<EventRow[]>;
  listUserDevices(): Promise<DeviceRow[]>;
  listUserSessions(): Promise<SessionRow[]>;
  listProjectIps(): Promise<ReadonlyMap<string, IpEntityRow>>;
  getBaseline(userId: string | null, featureName: string): Promise<BaselineRow | null>;
  getIpEntity(ipId: string): Promise<IpEntityRow | null>;
  getSession(sessionId: string): Promise<SessionRow | null>;
  getDevice(deviceId: string): Promise<DeviceRow | null>;
  getResource(resourceId: string): Promise<ResourceRow | null>;
  isResourceSensitive(resourceId: string): Promise<boolean>;
}

export interface Detector {
  readonly name: string;
  evaluate(ctx: DetectorContext): Promise<CandidateSignal[]> | CandidateSignal[];
}

export function createDetectorContext(
  repos: RepositoryRegistry,
  projectId: string,
  event: EventRow,
  settings: ProjectSettings,
): DetectorContext {
  let cachedIpMap: Map<string, IpEntityRow> | null = null;
  let cachedResourceMap: Map<string, ResourceRow> | null = null;

  async function loadIps(): Promise<Map<string, IpEntityRow>> {
    if (!cachedIpMap) {
      const ips = await repos.entities.listIpEntities(projectId);
      cachedIpMap = new Map(ips.map((ip) => [ip.id, ip]));
    }
    return cachedIpMap;
  }

  async function loadResources(): Promise<Map<string, ResourceRow>> {
    if (!cachedResourceMap) {
      const resources = await repos.entities.listResources(projectId);
      cachedResourceMap = new Map(resources.map((r) => [r.id, r]));
    }
    return cachedResourceMap;
  }

  return {
    projectId,
    event,
    settings,
    now: event.ts,
    async listUserEventsInWindow(
      windowSeconds: number,
      asOf: Date = event.ts,
    ): Promise<EventRow[]> {
      if (!event.user_id) return [];
      const from = new Date(asOf.getTime() - windowSeconds * 1000);
      return repos.events.listEvents(projectId, {
        user_id: event.user_id,
        from,
        to: asOf,
        limit: 1000,
      });
    },
    async listIpEventsInWindow(
      ipId: string,
      windowSeconds: number,
      asOf: Date = event.ts,
    ): Promise<EventRow[]> {
      const from = new Date(asOf.getTime() - windowSeconds * 1000);
      return repos.events.listEvents(projectId, {
        ip_id: ipId,
        from,
        to: asOf,
        limit: 1000,
      });
    },
    async listUserDevices(): Promise<DeviceRow[]> {
      if (!event.user_id) return [];
      return repos.entities.listDevicesByUser(projectId, event.user_id);
    },
    async listUserSessions(): Promise<SessionRow[]> {
      if (!event.user_id) return [];
      return repos.entities.listSessionsByUser(projectId, event.user_id);
    },
    async listProjectIps(): Promise<ReadonlyMap<string, IpEntityRow>> {
      return loadIps();
    },
    async getBaseline(userId: string | null, featureName: string): Promise<BaselineRow | null> {
      return repos.detection.getBaseline(projectId, userId, featureName);
    },
    async getIpEntity(ipId: string): Promise<IpEntityRow | null> {
      const map = await loadIps();
      return map.get(ipId) ?? null;
    },
    async getSession(sessionId: string): Promise<SessionRow | null> {
      if (!event.user_id) return null;
      const sessions = await repos.entities.listSessionsByUser(projectId, event.user_id);
      return sessions.find((s) => s.id === sessionId) ?? null;
    },
    async getDevice(deviceId: string): Promise<DeviceRow | null> {
      if (!event.user_id) return null;
      const devices = await repos.entities.listDevicesByUser(projectId, event.user_id);
      return devices.find((d) => d.id === deviceId) ?? null;
    },
    async getResource(resourceId: string): Promise<ResourceRow | null> {
      const map = await loadResources();
      return map.get(resourceId) ?? null;
    },
    async isResourceSensitive(resourceId: string): Promise<boolean> {
      const res = await this.getResource(resourceId);
      if (!res) return false;
      if (res.sensitivity === 'sensitive') return true;
      const lower = res.name.toLowerCase();
      return settings.thresholds.r4_compromise_chain.sensitive_keywords.some((kw) =>
        lower.includes(kw.toLowerCase()),
      );
    },
  };
}
