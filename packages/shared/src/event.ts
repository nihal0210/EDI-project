import { z } from 'zod';
import {
  MAX_EVENT_BATCH_SIZE,
  MAX_EVENT_META_BYTES,
  MAX_FUTURE_TIMESTAMP_MS,
} from './constants.js';
import {
  EventSourceSchema,
  EventStatusSchema,
  EventTypeSchema,
  RESOURCE_REQUIRED_EVENT_TYPES,
  USER_REQUIRED_EVENT_TYPES,
} from './enums.js';

const UTC_ISO_8601_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;

export function isValidUtcIso8601(value: string): boolean {
  if (!UTC_ISO_8601_REGEX.test(value)) {
    return false;
  }
  const parsed = Date.parse(value);
  return Number.isFinite(parsed);
}

/**
 * Builds the Common Event Schema (PRD Section 7.1) parameterized by a clock function
 * so deterministic tests can validate timestamps against a fixed clock.
 */
export function createIngestEventSchema(nowFn: () => Date = () => new Date()) {
  return z
    .object({
      event_id: z.uuid(),
      type: EventTypeSchema,
      timestamp: z.string().refine(isValidUtcIso8601, {
        error: 'timestamp must be a valid UTC ISO-8601 string ending in Z',
      }),
      external_uid: z.string().min(1).max(256).optional(),
      session_id: z.string().min(1).max(256).optional(),
      device_id: z.string().min(1).max(256).optional(),
      resource: z.string().min(1).max(512).optional(),
      status: EventStatusSchema.optional(),
      error_code: z.string().min(1).max(128).optional(),
      meta: z
        .record(z.string(), z.unknown())
        .refine(
          (value) => Buffer.byteLength(JSON.stringify(value), 'utf8') <= MAX_EVENT_META_BYTES,
          {
            error: `meta exceeds maximum size of ${String(MAX_EVENT_META_BYTES)} bytes`,
          },
        )
        .optional(),
      source: EventSourceSchema,
      sdk_version: z.string().min(1).max(64).optional(),
    })
    .superRefine((event, ctx) => {
      const tsMs = Date.parse(event.timestamp);
      const maxAllowedMs = nowFn().getTime() + MAX_FUTURE_TIMESTAMP_MS;
      if (Number.isFinite(tsMs) && tsMs > maxAllowedMs) {
        ctx.addIssue({
          code: 'custom',
          path: ['timestamp'],
          message: 'timestamp cannot be more than 24 hours in the future',
        });
      }

      if (USER_REQUIRED_EVENT_TYPES.has(event.type) && !event.external_uid) {
        ctx.addIssue({
          code: 'custom',
          path: ['external_uid'],
          message: `external_uid is required for event type ${event.type}`,
        });
      }

      if (event.source === 'sdk') {
        if (!event.session_id) {
          ctx.addIssue({
            code: 'custom',
            path: ['session_id'],
            message: 'session_id is required for SDK events',
          });
        }
        if (!event.device_id) {
          ctx.addIssue({
            code: 'custom',
            path: ['device_id'],
            message: 'device_id is required for SDK events',
          });
        }
      }

      if (RESOURCE_REQUIRED_EVENT_TYPES.has(event.type) && !event.resource) {
        ctx.addIssue({
          code: 'custom',
          path: ['resource'],
          message: `resource is required for event type ${event.type}`,
        });
      }
    });
}

export const IngestEventSchema = createIngestEventSchema();
export type IngestEvent = z.infer<typeof IngestEventSchema>;

export function createIngestBatchSchema(nowFn: () => Date = () => new Date()) {
  return z.object({
    events: z.array(createIngestEventSchema(nowFn)).min(1).max(MAX_EVENT_BATCH_SIZE),
  });
}

export const IngestBatchSchema = createIngestBatchSchema();
export type IngestBatch = z.infer<typeof IngestBatchSchema>;

export interface PlatformEnrichmentFields {
  project_id: string;
  received_at: string;
  ip_hash: string;
  geo_country: string | null;
  geo_city: string | null;
  geo_lat: number | null;
  geo_lon: number | null;
  asn: number | null;
  isp: string | null;
  ua_browser: string | null;
  ua_os: string | null;
  ua_device_class: string | null;
}

export type EnrichedEvent = IngestEvent & PlatformEnrichmentFields;
