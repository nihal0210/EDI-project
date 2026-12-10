import {
  createSummaryProviderFromEnv,
  type SummaryProvider,
  type WeeklyReportFacts,
} from '@watchtower/summaries';
import type { AlertRow, ReportRow, RepositoryRegistry } from '../db/index.js';

export interface WeeklyReportMetrics {
  active_users: number;
  new_users: number;
  login_success_count: number;
  login_failed_count: number;
  login_failure_rate: number;
  peak_hours: number[][]; // 7 weekdays (0=Sun..6=Sat) x 24 UTC hours
  peak_hour_utc: number | null;
  top_countries: Array<{ country: string; count: number }>;
  device_mix: Array<{ device_class: string; count: number }>;
  new_device_trend: Array<{ day: string; count: number }>;
  alerts_by_type: Record<string, number>;
  top_risky_users: Array<{
    user_id: string;
    external_uid: string;
    current_risk: number;
    current_status: string;
  }>;
  content_most_accessed: Array<{ resource: string; count: number }>;
}

export async function computeReportMetrics(
  repos: RepositoryRegistry,
  projectId: string,
  periodStart: Date,
  periodEnd: Date,
): Promise<WeeklyReportMetrics> {
  const startMs = periodStart.getTime();
  const endMs = periodEnd.getTime();

  const [events, users, devices, ips, resources, alerts] = await Promise.all([
    repos.events.listEvents(projectId, { from: periodStart, to: periodEnd, limit: 50_000 }),
    repos.entities.listMonitoredUsers(projectId),
    repos.entities.listDevices(projectId),
    repos.entities.listIpEntities(projectId),
    repos.entities.listResources(projectId),
    repos.detection.listAlerts(projectId),
  ]);

  const ipMap = new Map(ips.map((ip) => [ip.id, ip]));
  const resMap = new Map(resources.map((r) => [r.id, r]));

  const activeUserIds = new Set<string>();
  const peakHours = Array.from({ length: 7 }, () => new Array<number>(24).fill(0));
  const hourTotals = new Array<number>(24).fill(0);
  const countryCounts = new Map<string, number>();
  const resourceCounts = new Map<string, number>();

  let loginSuccessCount = 0;
  let loginFailedCount = 0;

  for (const ev of events) {
    if (ev.user_id) activeUserIds.add(ev.user_id);
    if (ev.type === 'login_success') loginSuccessCount += 1;
    if (ev.type === 'login_failed') loginFailedCount += 1;

    const dayOfWeek = ev.ts.getUTCDay();
    const hour = ev.ts.getUTCHours();
    const row = peakHours[dayOfWeek];
    if (row) {
      row[hour] = (row[hour] ?? 0) + 1;
    }
    hourTotals[hour] = (hourTotals[hour] ?? 0) + 1;

    if (ev.ip_id) {
      const country = ipMap.get(ev.ip_id)?.country ?? 'UNKNOWN';
      countryCounts.set(country, (countryCounts.get(country) ?? 0) + 1);
    }

    if (ev.resource_id) {
      const resName = resMap.get(ev.resource_id)?.name;
      if (resName) {
        resourceCounts.set(resName, (resourceCounts.get(resName) ?? 0) + 1);
      }
    }
  }

  let peakHourUtc: number | null = null;
  let bestHourCount = 0;
  for (let h = 0; h < 24; h += 1) {
    const cnt = hourTotals[h] ?? 0;
    if (cnt > bestHourCount) {
      bestHourCount = cnt;
      peakHourUtc = h;
    }
  }

  const newUsers = users.filter((u) => {
    const t = u.first_seen.getTime();
    return t >= startMs && t <= endMs;
  }).length;

  const deviceClassCounts = new Map<string, number>();
  const newDevicesByDay = new Map<string, number>();
  for (const d of devices) {
    const cls = d.ua_device_class ?? 'unknown';
    deviceClassCounts.set(cls, (deviceClassCounts.get(cls) ?? 0) + 1);
    const fsMs = d.first_seen.getTime();
    if (fsMs >= startMs && fsMs <= endMs) {
      const dayKey = d.first_seen.toISOString().slice(0, 10);
      newDevicesByDay.set(dayKey, (newDevicesByDay.get(dayKey) ?? 0) + 1);
    }
  }

  const alertsByType: Record<string, number> = {};
  for (const a of alerts) {
    const cMs = a.created_at.getTime();
    if (cMs >= startMs && cMs <= endMs) {
      alertsByType[a.rule_or_detector] = (alertsByType[a.rule_or_detector] ?? 0) + 1;
    }
  }

  const totalLogins = loginSuccessCount + loginFailedCount;
  const loginFailureRate =
    totalLogins > 0 ? Math.round((loginFailedCount / totalLogins) * 1000) / 10 : 0;

  return {
    active_users: activeUserIds.size,
    new_users: newUsers,
    login_success_count: loginSuccessCount,
    login_failed_count: loginFailedCount,
    login_failure_rate: loginFailureRate,
    peak_hours: peakHours,
    peak_hour_utc: peakHourUtc,
    top_countries: [...countryCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([country, count]) => ({ country, count })),
    device_mix: [...deviceClassCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([device_class, count]) => ({ device_class, count })),
    new_device_trend: [...newDevicesByDay.entries()]
      .sort((a, b) => a[0].localeCompare(b[0]))
      .map(([day, count]) => ({ day, count })),
    alerts_by_type: alertsByType,
    top_risky_users: [...users]
      .sort((a, b) => b.current_risk - a.current_risk)
      .slice(0, 5)
      .map((u) => ({
        user_id: u.id,
        external_uid: u.external_uid,
        current_risk: u.current_risk,
        current_status: u.current_status,
      })),
    content_most_accessed: [...resourceCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([resource, count]) => ({ resource, count })),
  };
}

export async function generateAndStoreReport(input: {
  repos: RepositoryRegistry;
  projectId: string;
  periodStart: Date;
  periodEnd: Date;
  summaryProvider?: SummaryProvider;
}): Promise<ReportRow> {
  const project = await input.repos.projects.getProjectById(input.projectId);
  if (!project) {
    throw new Error('Project not found');
  }

  const metrics = await computeReportMetrics(
    input.repos,
    input.projectId,
    input.periodStart,
    input.periodEnd,
  );

  const facts: WeeklyReportFacts = {
    project_name: project.name,
    period_start: input.periodStart.toISOString(),
    period_end: input.periodEnd.toISOString(),
    active_users: metrics.active_users,
    new_users: metrics.new_users,
    login_success_count: metrics.login_success_count,
    login_failed_count: metrics.login_failed_count,
    login_failure_rate: metrics.login_failure_rate,
    peak_hour_utc: metrics.peak_hour_utc,
    top_countries: metrics.top_countries,
    device_mix: metrics.device_mix,
    alerts_by_type: metrics.alerts_by_type,
    top_risky_users: metrics.top_risky_users.map((u) => ({
      external_uid: u.external_uid,
      current_risk: u.current_risk,
      current_status: u.current_status,
    })),
    content_most_accessed: metrics.content_most_accessed,
  };

  const provider =
    input.summaryProvider ?? createSummaryProviderFromEnv(project.settings.llm_provider);
  const summaryRes = await provider.summarizeReport(facts);

  return input.repos.responseAndReports.createReport({
    project_id: input.projectId,
    period_start: input.periodStart,
    period_end: input.periodEnd,
    metrics: metrics as unknown as Record<string, unknown>,
    summary_text: summaryRes.text,
  });
}

export async function explainAlertPlainLanguage(input: {
  alert: AlertRow;
  externalUid: string | null;
  currentRisk: number;
  summaryProvider?: SummaryProvider;
}): Promise<string> {
  const provider = input.summaryProvider ?? createSummaryProviderFromEnv();
  const result = await provider.summarizeAlert({
    external_uid: input.externalUid,
    rule_or_detector: input.alert.rule_or_detector,
    severity: input.alert.severity,
    title: input.alert.title,
    current_risk: input.currentRisk,
    reasons: input.alert.reasons.map((r) => ({
      signal: r.signal,
      probability: r.probability,
      summary: r.summary,
    })),
  });
  return result.text;
}
