import {
  createIngestEventSchema,
  type IngestEvent,
  type ResourceSensitivity,
} from '@watchtower/shared';
import type { EventRow, ProjectRow, RepositoryRegistry } from '../db/index.js';
import { decryptSecret, hmacIp } from '../crypto/secrets.js';
import { normalizeIp, type GeoResolver } from '../enrichment/geo.js';
import { parseUserAgent } from '../enrichment/ua.js';

export interface RejectedEventItem {
  index: number;
  reason: string;
}

export interface IngestBatchResult {
  accepted: number;
  duplicates: number;
  rejected: RejectedEventItem[];
}

export interface IngestionServiceDeps {
  repos: RepositoryRegistry;
  geoResolver: GeoResolver;
  encryptionKey: Buffer;
  nowFn?: () => Date;
  onEventStored?: (event: EventRow) => Promise<void>;
}

function classifyResourceSensitivity(
  name: string,
  sensitiveKeywords: readonly string[],
): ResourceSensitivity {
  const lower = name.toLowerCase();
  for (const keyword of sensitiveKeywords) {
    if (lower.includes(keyword.toLowerCase())) {
      return 'sensitive';
    }
  }
  return 'normal';
}

export class IngestionService {
  private readonly nowFn: () => Date;

  public constructor(private readonly deps: IngestionServiceDeps) {
    this.nowFn = deps.nowFn ?? (() => new Date());
  }

  public async ingestBatch(input: {
    project: ProjectRow;
    rawEvents: readonly unknown[];
    clientIp: string;
    userAgent: string | undefined;
  }): Promise<IngestBatchResult> {
    const { project, rawEvents, clientIp, userAgent } = input;
    const eventSchema = createIngestEventSchema(this.nowFn);

    const rejected: RejectedEventItem[] = [];
    const valid: IngestEvent[] = [];

    for (let i = 0; i < rawEvents.length; i += 1) {
      const parsed = eventSchema.safeParse(rawEvents[i]);
      if (!parsed.success) {
        const message = parsed.error.issues
          .map((issue) => `${issue.path.join('.') || 'event'}: ${issue.message}`)
          .join('; ');
        rejected.push({ index: i, reason: message });
      } else {
        valid.push(parsed.data);
      }
    }

    if (valid.length === 0) {
      return { accepted: 0, duplicates: 0, rejected };
    }

    // Section 10.1: events in a batch are processed in timestamp order
    valid.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

    const normalizedIp = normalizeIp(clientIp);
    const hmacSecret = decryptSecret(project.hmac_secret_encrypted, this.deps.encryptionKey);
    const ipHash = hmacIp(normalizedIp, hmacSecret);
    const geo = await this.deps.geoResolver.resolve(normalizedIp);
    const ua = parseUserAgent(userAgent);

    const now = this.nowFn();
    const storeRawIp = project.settings.privacy.store_raw_ip;
    const rawIpToStore = storeRawIp ? normalizedIp : null;
    const rawIpExpiresAt = storeRawIp
      ? new Date(now.getTime() + project.settings.privacy.raw_ip_retention_days * 86_400_000)
      : null;

    let accepted = 0;
    let duplicates = 0;

    for (const ev of valid) {
      const eventTs = new Date(ev.timestamp);

      const userRow = ev.external_uid
        ? await this.deps.repos.entities.upsertMonitoredUser({
            project_id: project.id,
            external_uid: ev.external_uid,
            seen_at: eventTs,
          })
        : null;

      const deviceRow =
        ev.device_id && userRow
          ? await this.deps.repos.entities.upsertDevice({
              project_id: project.id,
              device_key: ev.device_id,
              user_id: userRow.id,
              seen_at: eventTs,
              ua_browser: ua.browser,
              ua_os: ua.os,
              ua_device_class: ua.deviceClass,
            })
          : null;

      const sessionRow =
        ev.session_id && userRow
          ? await this.deps.repos.entities.upsertSession({
              project_id: project.id,
              session_key: ev.session_id,
              user_id: userRow.id,
              device_id: deviceRow?.id ?? null,
              started_at: eventTs,
              last_heartbeat_at: ev.type === 'heartbeat' ? eventTs : null,
              ended_at: ev.type === 'logout' ? eventTs : null,
            })
          : null;

      const ipRow = await this.deps.repos.entities.upsertIpEntity({
        project_id: project.id,
        ip_hash: ipHash,
        raw_ip: rawIpToStore,
        raw_ip_expires_at: rawIpExpiresAt,
        country: geo.country,
        city: geo.city,
        lat: geo.lat,
        lon: geo.lon,
        asn: geo.asn,
        isp: geo.isp,
        seen_at: eventTs,
      });

      const resourceRow = ev.resource
        ? await this.deps.repos.entities.upsertResource({
            project_id: project.id,
            name: ev.resource,
            sensitivity: classifyResourceSensitivity(
              ev.resource,
              project.settings.thresholds.r4_compromise_chain.sensitive_keywords,
            ),
            seen_at: eventTs,
          })
        : null;

      const mergedMeta: Record<string, unknown> | null =
        userAgent && userAgent.trim().length > 0 && typeof ev.meta?.['user_agent'] !== 'string'
          ? { ...(ev.meta ?? {}), user_agent: userAgent.trim().slice(0, 200) }
          : (ev.meta ?? null);

      const insertRes = await this.deps.repos.events.insertEvent({
        project_id: project.id,
        event_id: ev.event_id,
        type: ev.type,
        ts: eventTs,
        received_at: now,
        user_id: userRow?.id ?? null,
        session_id: sessionRow?.id ?? null,
        device_id: deviceRow?.id ?? null,
        ip_id: ipRow.id,
        resource_id: resourceRow?.id ?? null,
        status: ev.status ?? null,
        error_code: ev.error_code ?? null,
        meta: mergedMeta,
        source: ev.source,
        sdk_version: ev.sdk_version ?? null,
        raw_ip: rawIpToStore,
        raw_ip_expires_at: rawIpExpiresAt,
      });

      if (insertRes.duplicate) {
        duplicates += 1;
      } else {
        accepted += 1;
        if (this.deps.onEventStored) {
          await this.deps.onEventStored(insertRes.event);
        }
      }
    }

    return { accepted, duplicates, rejected };
  }
}
