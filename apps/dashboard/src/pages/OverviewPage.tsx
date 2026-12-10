import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertTriangle, CheckCircle, Users } from 'lucide-react';
import type { OverviewResponseDto } from '../lib/api.js';
import { RISK_COLORS } from '../lib/graphStyles.js';

export interface OverviewPageProps {
  overview: OverviewResponseDto | null;
  onInvestigateUser: (externalUid: string) => void;
}

export function OverviewPage({ overview, onInvestigateUser }: OverviewPageProps) {
  if (!overview) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-8 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400">
        Loading project overview...
      </div>
    );
  }

  const openAlertTotal =
    overview.open_alerts_by_severity.low +
    overview.open_alerts_by_severity.medium +
    overview.open_alerts_by_severity.high +
    overview.open_alerts_by_severity.critical;

  const riskSeries = [
    {
      name: 'Users',
      ACTIVE: overview.risk_distribution.ACTIVE,
      SUSPICIOUS: overview.risk_distribution.SUSPICIOUS,
      CRITICAL: overview.risk_distribution.CRITICAL,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Top metric cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Active Users (15m)</span>
            <Users className="h-4 w-4 text-teal-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{overview.active_users_now}</div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Events / min</span>
            <Activity className="h-4 w-4 text-sky-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{overview.events_per_minute}</div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Total stored: {overview.total_events}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Open Alerts</span>
            <AlertTriangle className="h-4 w-4 text-amber-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{openAlertTotal}</div>
          <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            C:{overview.open_alerts_by_severity.critical} · H:
            {overview.open_alerts_by_severity.high} · M:{overview.open_alerts_by_severity.medium} ·
            L:
            {overview.open_alerts_by_severity.low}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Login Success Rate</span>
            <CheckCircle className="h-4 w-4 text-teal-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{overview.login_success_rate}%</div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-4 lg:col-span-2 dark:border-slate-800 dark:bg-slate-900">
          <h3 className="mb-3 text-sm font-semibold">Event Throughput</h3>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={overview.event_series}>
                <XAxis
                  dataKey="ts"
                  tickFormatter={(v: string) => v.slice(11, 16)}
                  tick={{ fontSize: 11 }}
                />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Area
                  type="monotone"
                  dataKey="count"
                  stroke="#14b8a6"
                  fill="#14b8a6"
                  fillOpacity={0.2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <h3 className="mb-3 text-sm font-semibold">User Risk Distribution</h3>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskSeries}>
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="ACTIVE" fill={RISK_COLORS.ACTIVE} />
                <Bar dataKey="SUSPICIOUS" fill={RISK_COLORS.SUSPICIOUS} />
                <Bar dataKey="CRITICAL" fill={RISK_COLORS.CRITICAL} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Top 5 Risky Users */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h3 className="mb-3 text-sm font-semibold">Top 5 Risky Users</h3>
        {overview.top_risky_users.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">No monitored users yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="py-2">User</th>
                  <th className="py-2">Risk Score</th>
                  <th className="py-2">Status</th>
                  <th className="py-2">Last Seen</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {overview.top_risky_users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2 font-mono font-medium">{u.external_uid}</td>
                    <td className="py-2 font-semibold">{u.current_risk}</td>
                    <td className="py-2">
                      <span
                        className="rounded-full px-2 py-0.5 text-[11px] font-semibold text-white"
                        style={{ backgroundColor: RISK_COLORS[u.current_status] }}
                      >
                        {u.current_status}
                      </span>
                    </td>
                    <td className="py-2 text-slate-500 dark:text-slate-400">
                      {new Date(u.last_seen).toLocaleString()}
                    </td>
                    <td className="py-2 text-right">
                      <button
                        type="button"
                        onClick={() => {
                          onInvestigateUser(u.external_uid);
                        }}
                        className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                      >
                        Investigate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
