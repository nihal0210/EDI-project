import { FileDown, FileText, Sparkles } from 'lucide-react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { WeeklyReportDto } from '../lib/api.js';

const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'] as const;

export interface ReportsPageProps {
  reports: WeeklyReportDto[];
  generating: boolean;
  onGenerateReport: () => Promise<void>;
  onInvestigateUser: (externalUid: string) => void;
}

export function ReportsPage({
  reports,
  generating,
  onGenerateReport,
  onInvestigateUser,
}: ReportsPageProps) {
  const latest = reports[0] ?? null;
  const metrics = latest?.metrics ?? null;

  const alertTypeBars = metrics
    ? Object.entries(metrics.alerts_by_type).map(([type, count]) => ({ type, count }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <FileText className="h-4 w-4 text-teal-500" />
            Weekly Security & Behaviour Reports
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Generated strictly from stored metrics; AI summaries never inspect raw IPs or emails.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {latest && (
            <a
              data-testid="export-pdf-link"
              href={`/api/reports/${encodeURIComponent(latest.id)}/pdf`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            >
              <FileDown className="h-3.5 w-3.5" />
              Export PDF
            </a>
          )}
          <button
            type="button"
            data-testid="generate-report-btn"
            disabled={generating}
            onClick={() => {
              void onGenerateReport();
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-teal-700 disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {generating ? 'Generating...' : 'Generate Weekly Report'}
          </button>
        </div>
      </div>

      {!latest || !metrics ? (
        <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
          No reports generated yet. Click &ldquo;Generate Weekly Report&rdquo; to compute metrics
          and summary.
        </div>
      ) : (
        <>
          {/* Summary */}
          <div
            data-testid="report-summary-card"
            className="rounded-xl border border-teal-200 bg-teal-50 p-5 text-sm text-teal-950 dark:border-teal-900 dark:bg-teal-950/60 dark:text-teal-100"
          >
            <div className="mb-1 text-xs font-semibold uppercase tracking-wide text-teal-700 dark:text-teal-300">
              Report Summary ({latest.period_start.slice(0, 10)} – {latest.period_end.slice(0, 10)})
            </div>
            <p>{latest.summary_text}</p>
          </div>

          {/* KPI Strip */}
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs text-slate-500 dark:text-slate-400">Active Users</div>
              <div className="mt-1 text-2xl font-bold">{metrics.active_users}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs text-slate-500 dark:text-slate-400">New Users</div>
              <div className="mt-1 text-2xl font-bold">{metrics.new_users}</div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs text-slate-500 dark:text-slate-400">Logins (Fail Rate)</div>
              <div className="mt-1 text-2xl font-bold">
                {metrics.login_success_count + metrics.login_failed_count}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {metrics.login_failure_rate}% failed
              </div>
            </div>
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs text-slate-500 dark:text-slate-400">Peak Hour (UTC)</div>
              <div className="mt-1 text-2xl font-bold">
                {metrics.peak_hour_utc !== null
                  ? `${String(metrics.peak_hour_utc).padStart(2, '0')}:00`
                  : '-'}
              </div>
            </div>
          </div>

          {/* Peak Hours Heatmap */}
          <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
            <h3 className="mb-3 text-sm font-semibold">Peak Hours Heatmap (Weekday x UTC Hour)</h3>
            <div className="overflow-x-auto">
              <div className="min-w-[640px] space-y-1 text-[10px]">
                {metrics.peak_hours.map((row, dayIdx) => {
                  const maxVal = Math.max(1, ...metrics.peak_hours.flat());
                  return (
                    <div
                      key={WEEKDAYS[dayIdx] ?? String(dayIdx)}
                      className="flex items-center gap-1"
                    >
                      <span className="w-8 font-mono text-slate-500">{WEEKDAYS[dayIdx]}</span>
                      <div className="grid flex-1 grid-cols-24 gap-0.5">
                        {row.map((val, hourIdx) => {
                          const intensity = val / maxVal;
                          const cls =
                            val === 0
                              ? 'bg-slate-100 dark:bg-slate-800'
                              : intensity > 0.6
                                ? 'bg-teal-600 text-white'
                                : 'bg-teal-300 dark:bg-teal-800';
                          return (
                            <div
                              key={String(hourIdx)}
                              title={`${WEEKDAYS[dayIdx] ?? ''} ${String(hourIdx)}:00 UTC = ${String(val)}`}
                              className={`flex h-5 items-center justify-center rounded-xs ${cls}`}
                            >
                              {val > 0 ? val : ''}
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Charts: Countries, Device Mix, Alerts */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <h3 className="mb-3 text-sm font-semibold">Top Countries</h3>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={metrics.top_countries}>
                    <XAxis dataKey="country" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#14b8a6" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <h3 className="mb-3 text-sm font-semibold">Device Mix</h3>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={metrics.device_mix}>
                    <XAxis dataKey="device_class" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#6366f1" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <h3 className="mb-3 text-sm font-semibold">Alerts by Detector</h3>
              <div className="h-48">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={alertTypeBars}>
                    <XAxis dataKey="type" tick={{ fontSize: 11 }} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <Tooltip />
                    <Bar dataKey="count" fill="#f59e0b" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Risky Users & Most Accessed Content */}
          <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-4 text-xs dark:border-slate-800 dark:bg-slate-900">
              <h3 className="mb-2 text-sm font-semibold">Top Risky Users</h3>
              <ul className="space-y-1.5">
                {metrics.top_risky_users.map((u) => (
                  <li key={u.user_id} className="flex items-center justify-between">
                    <button
                      type="button"
                      onClick={() => {
                        onInvestigateUser(u.external_uid);
                      }}
                      className="font-mono text-teal-600 underline dark:text-teal-400"
                    >
                      {u.external_uid}
                    </button>
                    <span className="font-semibold">
                      {u.current_risk} ({u.current_status})
                    </span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 text-xs dark:border-slate-800 dark:bg-slate-900">
              <h3 className="mb-2 text-sm font-semibold">Most Accessed Content</h3>
              {metrics.content_most_accessed.length === 0 ? (
                <p className="text-slate-500 dark:text-slate-400">No resource accesses recorded.</p>
              ) : (
                <ul className="space-y-1.5">
                  {metrics.content_most_accessed.map((c) => (
                    <li key={c.resource} className="flex items-center justify-between">
                      <span className="font-mono">{c.resource}</span>
                      <span className="font-semibold">{c.count}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
