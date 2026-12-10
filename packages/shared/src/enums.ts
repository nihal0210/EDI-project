import { z } from 'zod';
import { RISK_BAND_THRESHOLDS } from './constants.js';

export const EVENT_TYPES = [
  'login_success',
  'login_failed',
  'logout',
  'signup',
  'content_play',
  'heartbeat',
  'content_stop',
  'resource_access',
  'segment_request',
  'device_registered',
] as const;

export const EventTypeSchema = z.enum(EVENT_TYPES);
export type EventType = z.infer<typeof EventTypeSchema>;

export const USER_REQUIRED_EVENT_TYPES: ReadonlySet<EventType> = new Set<EventType>([
  'login_success',
  'logout',
  'signup',
  'content_play',
  'heartbeat',
  'content_stop',
  'resource_access',
  'segment_request',
  'device_registered',
]);

export const RESOURCE_REQUIRED_EVENT_TYPES: ReadonlySet<EventType> = new Set<EventType>([
  'content_play',
  'heartbeat',
  'content_stop',
  'resource_access',
  'segment_request',
]);

export const EVENT_STATUSES = ['ok', 'failed', 'denied'] as const;
export const EventStatusSchema = z.enum(EVENT_STATUSES);
export type EventStatus = z.infer<typeof EventStatusSchema>;

export const EVENT_SOURCES = ['sdk', 'extension', 'rest'] as const;
export const EventSourceSchema = z.enum(EVENT_SOURCES);
export type EventSource = z.infer<typeof EventSourceSchema>;

export const RISK_STATUSES = ['ACTIVE', 'SUSPICIOUS', 'CRITICAL'] as const;
export const RiskStatusSchema = z.enum(RISK_STATUSES);
export type RiskStatus = z.infer<typeof RiskStatusSchema>;

export function riskStatusFromScore(score: number): RiskStatus {
  if (score >= RISK_BAND_THRESHOLDS.CRITICAL_MIN) return 'CRITICAL';
  if (score >= RISK_BAND_THRESHOLDS.SUSPICIOUS_MIN) return 'SUSPICIOUS';
  return 'ACTIVE';
}

export const ENTITY_TYPES = ['SERVER', 'USER', 'SESSION', 'DEVICE', 'IP', 'RESOURCE'] as const;
export const EntityTypeSchema = z.enum(ENTITY_TYPES);
export type EntityType = z.infer<typeof EntityTypeSchema>;

export const RELATION_TYPES = [
  'MONITORS',
  'HAS_SESSION',
  'USES_DEVICE',
  'BOUND_TO_IP',
  'OBSERVED_AT',
  'ACCESSED',
] as const;
export const RelationTypeSchema = z.enum(RELATION_TYPES);
export type RelationType = z.infer<typeof RelationTypeSchema>;

export const ALERT_STATES = ['open', 'investigating', 'resolved', 'false_positive'] as const;
export const AlertStateSchema = z.enum(ALERT_STATES);
export type AlertState = z.infer<typeof AlertStateSchema>;

export const ALERT_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export const AlertSeveritySchema = z.enum(ALERT_SEVERITIES);
export type AlertSeverity = z.infer<typeof AlertSeveritySchema>;

export const API_KEY_KINDS = ['pk', 'sk'] as const;
export const ApiKeyKindSchema = z.enum(API_KEY_KINDS);
export type ApiKeyKind = z.infer<typeof ApiKeyKindSchema>;

export const ADMIN_ROLES = ['owner', 'viewer'] as const;
export const AdminRoleSchema = z.enum(ADMIN_ROLES);
export type AdminRole = z.infer<typeof AdminRoleSchema>;

export const RESOURCE_SENSITIVITIES = ['normal', 'sensitive'] as const;
export const ResourceSensitivitySchema = z.enum(RESOURCE_SENSITIVITIES);
export type ResourceSensitivity = z.infer<typeof ResourceSensitivitySchema>;

export const WEBHOOK_EVENT_TYPES = [
  'account_sharing_suspected',
  'scraping_suspected',
  'device_limit_exceeded',
  'high_risk_login',
  'risk_status_changed',
] as const;
export const WebhookEventTypeSchema = z.enum(WEBHOOK_EVENT_TYPES);
export type WebhookEventType = z.infer<typeof WebhookEventTypeSchema>;

export const SUGGESTED_ACTIONS = ['none', 'warn', 'challenge', 'limit'] as const;
export const SuggestedActionSchema = z.enum(SUGGESTED_ACTIONS);
export type SuggestedAction = z.infer<typeof SuggestedActionSchema>;

export const LLM_PROVIDERS = ['template', 'claude', 'gemini', 'groq'] as const;
export const LlmProviderSchema = z.enum(LLM_PROVIDERS);
export type LlmProvider = z.infer<typeof LlmProviderSchema>;
