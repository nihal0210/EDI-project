import type { LlmProvider } from '@watchtower/shared';

export interface WeeklyReportFacts {
  project_name: string;
  period_start: string;
  period_end: string;
  active_users: number;
  new_users: number;
  login_success_count: number;
  login_failed_count: number;
  login_failure_rate: number;
  peak_hour_utc: number | null;
  top_countries: Array<{ country: string; count: number }>;
  device_mix: Array<{ device_class: string; count: number }>;
  alerts_by_type: Record<string, number>;
  top_risky_users: Array<{
    external_uid: string;
    current_risk: number;
    current_status: string;
  }>;
  content_most_accessed: Array<{ resource: string; count: number }>;
}

export interface AlertExplanationFacts {
  external_uid: string | null;
  rule_or_detector: string;
  severity: string;
  title: string;
  current_risk: number;
  reasons: Array<{
    signal: string;
    probability: number;
    summary: string;
  }>;
}

export interface SummaryResult {
  text: string;
  providerRequested: LlmProvider;
  providerUsed: LlmProvider;
  fallbackReason?: string;
}

export interface SummaryProvider {
  readonly name: LlmProvider;
  summarizeReport(facts: WeeklyReportFacts): Promise<SummaryResult>;
  summarizeAlert(facts: AlertExplanationFacts): Promise<SummaryResult>;
}
