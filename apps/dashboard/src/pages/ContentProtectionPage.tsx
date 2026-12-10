import { useEffect, useState } from 'react';
import type { AlertState, ProjectSettings } from '@watchtower/shared';
import { Laptop, ShieldAlert, Users } from 'lucide-react';
import type { ContentProtectionResponseDto } from '../lib/api.js';
import { RISK_COLORS } from '../lib/graphStyles.js';

export interface ContentProtectionPageProps {
  data: ContentProtectionResponseDto | null;
  settings: ProjectSettings | null;
  onSaveSettings: (next: ProjectSettings) => Promise<void>;
  onUpdateAlertState: (alertId: string, state: AlertState) => Promise<void>;
  onInvestigateUser: (externalUid: string) => void;
}

export function ContentProtectionPage({
  data,
  settings,
  onSaveSettings,
  onUpdateAlertState,
  onInvestigateUser,
}: ContentProtectionPageProps) {
  const currentLimit =
    data?.device_limit ?? settings?.thresholds.account_sharing.device_limit ?? null;
  const [limitInput, setLimitInput] = useState<string>(
    currentLimit !== null ? String(currentLimit) : '',
  );
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  useEffect(() => {
    setLimitInput(currentLimit !== null ? String(currentLimit) : '');
  }, [currentLimit]);

  const handleSaveDeviceLimit = async () => {
    if (!settings) return;
    const trimmed = limitInput.trim();
    const parsedLimit = trimmed === '' ? null : Number.parseInt(trimmed, 10);
    if (parsedLimit !== null && (!Number.isFinite(parsedLimit) || parsedLimit < 1)) {
      return;
    }

    const next = structuredClone(settings);
    next.thresholds.account_sharing.device_limit = parsedLimit;
    await onSaveSettings(next);
    setSavedNotice(
      parsedLimit === null
        ? 'Device limit removed (unlimited)'
        : `Device limit updated to ${String(parsedLimit)}`,
    );
    window.setTimeout(() => {
      setSavedNotice(null);
    }, 2000);
  };

  return (
    <div className="space-y-6">
      {/* Device Limit Setting */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold">Content Protection Policy</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Configure per-user device limit; accounts exceeding this count emit{' '}
              <code className="font-mono">device_limit_exceeded</code>.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <label htmlFor="device-limit-input" className="text-xs font-medium">
              Device Limit:
            </label>
            <input
              id="device-limit-input"
              data-testid="device-limit-input"
              type="number"
              min={1}
              placeholder="Unlimited"
              value={limitInput}
              onChange={(e) => {
                setLimitInput(e.target.value);
              }}
              className="w-28 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            />
            <button
              type="button"
              data-testid="save-device-limit-btn"
              onClick={() => {
                void handleSaveDeviceLimit();
              }}
              className="rounded-lg bg-teal-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-700"
            >
              Save Limit
            </button>
          </div>
        </div>

        {savedNotice && (
          <div
            data-testid="device-limit-saved"
            className="mt-3 rounded-lg border border-teal-200 bg-teal-50 px-3 py-1.5 text-xs text-teal-800 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200"
          >
            {savedNotice}
          </div>
        )}
      </div>

      {/* Sharing Suspects with Feature Breakdown */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center gap-2">
          <Users className="h-4 w-4 text-amber-500" />
          <h3 className="text-sm font-semibold">
            Account Sharing Suspects ({data?.sharing_suspects.length ?? 0})
          </h3>
        </div>

        {!data || data.sharing_suspects.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            No account sharing suspects detected in this project.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table data-testid="sharing-suspects-table" className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <tr>
                  <th className="py-2">User</th>
                  <th className="py-2">Sharing Score</th>
                  <th className="py-2">f_sim_far</th>
                  <th className="py-2">f_devices</th>
                  <th className="py-2">f_offhome</th>
                  <th className="py-2">f_churn</th>
                  <th className="py-2">f_clusters</th>
                  <th className="py-2">Devices</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                {data.sharing_suspects.map((s) => (
                  <tr key={s.user_id} data-testid={`sharing-suspect-${s.external_uid}`}>
                    <td className="py-2 font-mono">
                      <button
                        type="button"
                        onClick={() => {
                          onInvestigateUser(s.external_uid);
                        }}
                        className="text-teal-600 underline dark:text-teal-400"
                      >
                        {s.external_uid}
                      </button>
                    </td>
                    <td className="py-2 font-bold">
                      {Math.round(s.sharing_score * 100)}% ({s.sharing_score.toFixed(2)})
                    </td>
                    <td className="py-2 font-mono">{s.features.f_sim_far.toFixed(2)}</td>
                    <td className="py-2 font-mono">{s.features.f_devices.toFixed(2)}</td>
                    <td className="py-2 font-mono">{s.features.f_offhome.toFixed(2)}</td>
                    <td className="py-2 font-mono">{s.features.f_churn.toFixed(2)}</td>
                    <td className="py-2 font-mono">{s.features.f_clusters.toFixed(2)}</td>
                    <td className="py-2">{s.device_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Scraping Alerts */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-red-500" />
          <h3 className="text-sm font-semibold">
            Content Scraping Alerts ({data?.scraping_alerts.length ?? 0})
          </h3>
        </div>

        {!data || data.scraping_alerts.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            No scraping alerts recorded yet.
          </p>
        ) : (
          <div data-testid="scraping-alerts-list" className="space-y-2 text-xs">
            {data.scraping_alerts.map((a) => (
              <div
                key={a.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800"
              >
                <div>
                  <div className="font-semibold">
                    {a.title} ({a.severity.toUpperCase()} · {a.state})
                  </div>
                  <div className="text-slate-500 dark:text-slate-400">
                    User: <span className="font-mono">{a.external_uid ?? '-'}</span> · Detector:{' '}
                    <span className="font-mono">{a.rule_or_detector}</span>
                  </div>
                  {a.reasons[0] && (
                    <div className="mt-1 text-slate-700 dark:text-slate-300">
                      {a.reasons[0].summary}
                    </div>
                  )}
                </div>
                <div className="flex gap-1.5">
                  {a.state !== 'resolved' && (
                    <button
                      type="button"
                      onClick={() => {
                        void onUpdateAlertState(a.id, 'resolved');
                      }}
                      className="rounded bg-teal-600 px-2.5 py-1 font-medium text-white hover:bg-teal-700"
                    >
                      Resolve
                    </button>
                  )}
                  {a.state !== 'false_positive' && (
                    <button
                      type="button"
                      onClick={() => {
                        void onUpdateAlertState(a.id, 'false_positive');
                      }}
                      className="rounded border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                    >
                      False Positive
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Devices per User */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center gap-2">
          <Laptop className="h-4 w-4 text-indigo-500" />
          <h3 className="text-sm font-semibold">
            Device Registry per User ({data?.user_devices.length ?? 0})
          </h3>
        </div>

        {!data || data.user_devices.length === 0 ? (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            No monitored user devices yet.
          </p>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            {data.user_devices.map((u) => (
              <div
                key={u.user_id}
                className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800"
              >
                <div className="mb-2 flex items-center justify-between">
                  <button
                    type="button"
                    onClick={() => {
                      onInvestigateUser(u.external_uid);
                    }}
                    className="font-mono font-semibold text-teal-600 underline dark:text-teal-400"
                  >
                    {u.external_uid}
                  </button>
                  <span
                    className="rounded-full px-2 py-0.5 text-[10px] font-semibold text-white"
                    style={{ backgroundColor: RISK_COLORS[u.current_status] }}
                  >
                    {u.current_status} ({u.current_risk})
                  </span>
                </div>
                {u.devices.length === 0 ? (
                  <div className="text-slate-500 dark:text-slate-400">No devices registered.</div>
                ) : (
                  <ul className="space-y-1">
                    {u.devices.map((d) => (
                      <li
                        key={d.id}
                        className="flex items-center justify-between rounded bg-slate-50 px-2 py-1 dark:bg-slate-950"
                      >
                        <span className="font-mono text-[11px]">{d.device_key}</span>
                        <span className="text-slate-500 dark:text-slate-400">
                          {[d.ua_browser, d.ua_os, d.ua_device_class].filter(Boolean).join(' · ') ||
                            'Unknown UA'}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
