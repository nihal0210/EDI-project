import { z } from 'zod';
import { LlmProviderSchema } from './enums.js';

const RuleThresholdSchema = z.object({
  count: z.number().int().positive(),
  window_seconds: z.number().int().positive(),
  probability: z.number().min(0).max(1),
  suppress_seconds: z.number().int().nonnegative(),
});

export const ProjectSettingsSchema = z.object({
  thresholds: z
    .object({
      r1_repeated_failed_logins: RuleThresholdSchema.default({
        count: 5,
        window_seconds: 120,
        probability: 0.6,
        suppress_seconds: 120,
      }),
      r2_concurrent_sessions: RuleThresholdSchema.default({
        count: 2,
        window_seconds: 15,
        probability: 0.3,
        suppress_seconds: 60,
      }),
      r3_multiple_source_ips: RuleThresholdSchema.default({
        count: 3,
        window_seconds: 300,
        probability: 0.55,
        suppress_seconds: 300,
      }),
      r4_compromise_chain: z
        .object({
          window_seconds: z.number().int().positive().default(180),
          probability: z.number().min(0).max(1).default(0.85),
          suppress_seconds: z.number().int().nonnegative().default(180),
          sensitive_keywords: z
            .array(z.string().min(1))
            .default(['config', 'secret', 'finance', 'audit', 'customer']),
        })
        .default({
          window_seconds: 180,
          probability: 0.85,
          suppress_seconds: 180,
          sensitive_keywords: ['config', 'secret', 'finance', 'audit', 'customer'],
        }),
      r5_request_burst: RuleThresholdSchema.default({
        count: 15,
        window_seconds: 30,
        probability: 0.35,
        suppress_seconds: 60,
      }),
      baselines: z
        .object({
          min_events: z.number().int().positive().default(20),
          min_days: z.number().int().positive().default(3),
          b1_new_country_prob: z.number().min(0).max(1).default(0.45),
          b2_min_devices: z.number().int().positive().default(2),
          b2_new_device_prob: z.number().min(0).max(1).default(0.15),
          b3_min_distance_km: z.number().positive().default(300),
          b3_max_speed_kmh: z.number().positive().default(800),
          b3_impossible_travel_prob: z.number().min(0).max(1).default(0.8),
          b4_max_hour_share: z.number().min(0).max(1).default(0.02),
          b4_min_events: z.number().int().positive().default(30),
          b4_unusual_hour_prob: z.number().min(0).max(1).default(0.1),
          b5_min_z_score: z.number().positive().default(3.5),
          b5_min_events_per_minute: z.number().int().positive().default(10),
        })
        .default({
          min_events: 20,
          min_days: 3,
          b1_new_country_prob: 0.45,
          b2_min_devices: 2,
          b2_new_device_prob: 0.15,
          b3_min_distance_km: 300,
          b3_max_speed_kmh: 800,
          b3_impossible_travel_prob: 0.8,
          b4_max_hour_share: 0.02,
          b4_min_events: 30,
          b4_unusual_hour_prob: 0.1,
          b5_min_z_score: 3.5,
          b5_min_events_per_minute: 10,
        }),
      account_sharing: z
        .object({
          weights: z
            .object({
              sim_far: z.number().min(0).max(1).default(0.7),
              devices: z.number().min(0).max(1).default(0.25),
              offhome: z.number().min(0).max(1).default(0.3),
              churn: z.number().min(0).max(1).default(0.2),
              clusters: z.number().min(0).max(1).default(0.15),
            })
            .default({
              sim_far: 0.7,
              devices: 0.25,
              offhome: 0.3,
              churn: 0.2,
              clusters: 0.15,
            }),
          min_score: z.number().min(0).max(1).default(0.5),
          suppress_seconds: z.number().int().nonnegative().default(21_600),
          delta_reemit: z.number().min(0).max(1).default(0.2),
          device_limit: z.number().int().positive().nullable().default(null),
          device_limit_prob: z.number().min(0).max(1).default(0.3),
        })
        .default({
          weights: {
            sim_far: 0.7,
            devices: 0.25,
            offhome: 0.3,
            churn: 0.2,
            clusters: 0.15,
          },
          min_score: 0.5,
          suppress_seconds: 21_600,
          delta_reemit: 0.2,
          device_limit: null,
          device_limit_prob: 0.3,
        }),
      scraping: z
        .object({
          s1_max_speed_ratio: z.number().positive().default(3.0),
          s1_consecutive_windows: z.number().int().positive().default(2),
          s1_window_seconds: z.number().int().positive().default(60),
          s1_prob: z.number().min(0).max(1).default(0.65),
          s2_distinct_resources: z.number().int().positive().default(30),
          s2_window_seconds: z.number().int().positive().default(600),
          s2_prob: z.number().min(0).max(1).default(0.6),
          s3_automation_user_agents: z
            .array(z.string().min(1))
            .default(['curl', 'wget', 'python-requests', 'headless', 'ffmpeg', 'yt-dlp']),
          s3_prob: z.number().min(0).max(1).default(0.7),
          s4_max_duration_ratio: z.number().positive().default(0.2),
          s4_prob: z.number().min(0).max(1).default(0.4),
          s5_percentile_multiplier: z.number().positive().default(5),
          s5_min_bytes_mb: z.number().positive().default(200),
          s5_window_seconds: z.number().int().positive().default(600),
          s5_prob: z.number().min(0).max(1).default(0.55),
        })
        .default({
          s1_max_speed_ratio: 3.0,
          s1_consecutive_windows: 2,
          s1_window_seconds: 60,
          s1_prob: 0.65,
          s2_distinct_resources: 30,
          s2_window_seconds: 600,
          s2_prob: 0.6,
          s3_automation_user_agents: [
            'curl',
            'wget',
            'python-requests',
            'headless',
            'ffmpeg',
            'yt-dlp',
          ],
          s3_prob: 0.7,
          s4_max_duration_ratio: 0.2,
          s4_prob: 0.4,
          s5_percentile_multiplier: 5,
          s5_min_bytes_mb: 200,
          s5_window_seconds: 600,
          s5_prob: 0.55,
        }),
      graph: z
        .object({
          g1_min_identifiers: z.number().int().positive().default(5),
          g1_window_seconds: z.number().int().positive().default(600),
          g1_ip_prob: z.number().min(0).max(1).default(0.75),
          g1_user_prob: z.number().min(0).max(1).default(0.3),
          g2_min_resources: z.number().int().positive().default(20),
          g2_window_seconds: z.number().int().positive().default(300),
          g2_prob: z.number().min(0).max(1).default(0.4),
        })
        .default({
          g1_min_identifiers: 5,
          g1_window_seconds: 600,
          g1_ip_prob: 0.75,
          g1_user_prob: 0.3,
          g2_min_resources: 20,
          g2_window_seconds: 300,
          g2_prob: 0.4,
        }),
      risk_half_life_minutes: z.number().positive().default(60),
      signal_max_age_minutes: z.number().positive().default(360),
    })
    .default(() => ({
      r1_repeated_failed_logins: {
        count: 5,
        window_seconds: 120,
        probability: 0.6,
        suppress_seconds: 120,
      },
      r2_concurrent_sessions: {
        count: 2,
        window_seconds: 15,
        probability: 0.3,
        suppress_seconds: 60,
      },
      r3_multiple_source_ips: {
        count: 3,
        window_seconds: 300,
        probability: 0.55,
        suppress_seconds: 300,
      },
      r4_compromise_chain: {
        window_seconds: 180,
        probability: 0.85,
        suppress_seconds: 180,
        sensitive_keywords: ['config', 'secret', 'finance', 'audit', 'customer'],
      },
      r5_request_burst: {
        count: 15,
        window_seconds: 30,
        probability: 0.35,
        suppress_seconds: 60,
      },
      baselines: {
        min_events: 20,
        min_days: 3,
        b1_new_country_prob: 0.45,
        b2_min_devices: 2,
        b2_new_device_prob: 0.15,
        b3_min_distance_km: 300,
        b3_max_speed_kmh: 800,
        b3_impossible_travel_prob: 0.8,
        b4_max_hour_share: 0.02,
        b4_min_events: 30,
        b4_unusual_hour_prob: 0.1,
        b5_min_z_score: 3.5,
        b5_min_events_per_minute: 10,
      },
      account_sharing: {
        weights: {
          sim_far: 0.7,
          devices: 0.25,
          offhome: 0.3,
          churn: 0.2,
          clusters: 0.15,
        },
        min_score: 0.5,
        suppress_seconds: 21_600,
        delta_reemit: 0.2,
        device_limit: null,
        device_limit_prob: 0.3,
      },
      scraping: {
        s1_max_speed_ratio: 3.0,
        s1_consecutive_windows: 2,
        s1_window_seconds: 60,
        s1_prob: 0.65,
        s2_distinct_resources: 30,
        s2_window_seconds: 600,
        s2_prob: 0.6,
        s3_automation_user_agents: [
          'curl',
          'wget',
          'python-requests',
          'headless',
          'ffmpeg',
          'yt-dlp',
        ],
        s3_prob: 0.7,
        s4_max_duration_ratio: 0.2,
        s4_prob: 0.4,
        s5_percentile_multiplier: 5,
        s5_min_bytes_mb: 200,
        s5_window_seconds: 600,
        s5_prob: 0.55,
      },
      graph: {
        g1_min_identifiers: 5,
        g1_window_seconds: 600,
        g1_ip_prob: 0.75,
        g1_user_prob: 0.3,
        g2_min_resources: 20,
        g2_window_seconds: 300,
        g2_prob: 0.4,
      },
      risk_half_life_minutes: 60,
      signal_max_age_minutes: 360,
    })),
  privacy: z
    .object({
      store_raw_ip: z.boolean().default(false),
      raw_ip_retention_days: z.number().int().positive().default(30),
      store_user_profile: z.boolean().default(false),
      event_retention_days: z.number().int().positive().default(90),
    })
    .default({
      store_raw_ip: false,
      raw_ip_retention_days: 30,
      store_user_profile: false,
      event_retention_days: 90,
    }),
  webhooks_enabled: z.boolean().default(false),
  writeback_enabled: z.boolean().default(false),
  writeback_firebase_project_id: z.string().min(1).nullable().default(null),
  llm_provider: LlmProviderSchema.default('template'),
});

export type ProjectSettings = z.infer<typeof ProjectSettingsSchema>;

export const DEFAULT_PROJECT_SETTINGS: ProjectSettings = ProjectSettingsSchema.parse({});
