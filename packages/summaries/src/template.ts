import type {
  AlertExplanationFacts,
  SummaryProvider,
  SummaryResult,
  WeeklyReportFacts,
} from './types.js';

export function renderTemplateReportSummary(facts: WeeklyReportFacts): string {
  const totalAlerts = Object.values(facts.alerts_by_type).reduce((acc, v) => acc + v, 0);
  const totalLogins = facts.login_success_count + facts.login_failed_count;
  const topCountry = facts.top_countries[0];
  const topRisky = facts.top_risky_users[0];

  const parts: string[] = [
    `Weekly security summary for ${facts.project_name} (${facts.period_start.slice(0, 10)} to ${facts.period_end.slice(0, 10)}):`,
    `${String(facts.active_users)} active users and ${String(facts.new_users)} new users recorded across ${String(totalLogins)} login attempts (${String(facts.login_failure_rate)}% failure rate).`,
    `Total alerts triggered: ${String(totalAlerts)}.`,
  ];

  if (facts.peak_hour_utc !== null) {
    parts.push(`Peak activity occurred at ${String(facts.peak_hour_utc).padStart(2, '0')}:00 UTC.`);
  }
  if (topCountry) {
    parts.push(
      `Top country by traffic: ${topCountry.country} (${String(topCountry.count)} events).`,
    );
  }
  if (topRisky) {
    parts.push(
      `Highest risk user: ${topRisky.external_uid} with risk score ${String(topRisky.current_risk)} (${topRisky.current_status}).`,
    );
  }

  return parts.join(' ');
}

export function renderTemplateAlertSummary(facts: AlertExplanationFacts): string {
  const actor = facts.external_uid ? `user ${facts.external_uid}` : 'an unattributed source IP';
  const topReason = facts.reasons[0]?.summary ?? facts.title;
  return `${facts.severity.toUpperCase()} alert (${facts.rule_or_detector}) for ${actor} with risk score ${String(facts.current_risk)}: ${topReason}.`;
}

export class TemplateSummaryProvider implements SummaryProvider {
  public readonly name = 'template' as const;

  public summarizeReport(facts: WeeklyReportFacts): Promise<SummaryResult> {
    return Promise.resolve({
      text: renderTemplateReportSummary(facts),
      providerRequested: 'template',
      providerUsed: 'template',
    });
  }

  public summarizeAlert(facts: AlertExplanationFacts): Promise<SummaryResult> {
    return Promise.resolve({
      text: renderTemplateAlertSummary(facts),
      providerRequested: 'template',
      providerUsed: 'template',
    });
  }
}
