import { createSummaryProviderFromEnv, type WeeklyReportFacts } from './index.js';

async function main(): Promise<void> {
  const facts: WeeklyReportFacts = {
    project_name: 'Watchtower Sandbox Project',
    period_start: '2026-12-03T00:00:00.000Z',
    period_end: '2026-12-10T00:00:00.000Z',
    active_users: 42,
    new_users: 6,
    login_success_count: 180,
    login_failed_count: 20,
    login_failure_rate: 10,
    peak_hour_utc: 14,
    top_countries: [
      { country: 'IN', count: 160 },
      { country: 'GB', count: 40 },
    ],
    device_mix: [
      { device_class: 'desktop', count: 30 },
      { device_class: 'mobile', count: 12 },
    ],
    alerts_by_type: {
      rule_r1: 2,
      account_sharing: 1,
    },
    top_risky_users: [{ external_uid: 'user-alice', current_risk: 75, current_status: 'CRITICAL' }],
    content_most_accessed: [{ resource: 'course42/video1', count: 85 }],
  };

  const provider = createSummaryProviderFromEnv();
  const result = await provider.summarizeReport(facts);
  console.log(JSON.stringify(result, null, 2));
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
