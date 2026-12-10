import type { AlertState } from '@watchtower/shared';
import { ShieldAlert, X } from 'lucide-react';
import type { UserInvestigationDto } from '../lib/api.js';
import { RISK_COLORS } from '../lib/graphStyles.js';

export interface InvestigationPanelProps {
  detail: UserInvestigationDto | null;
  loading: boolean;
  writebackEnabled: boolean;
  actionFeedback: string | null;
  onClose: () => void;
  onUpdateAlertState: (alertId: string, state: AlertState) => Promise<void>;
  onRevokeSessions: (userId: string) => Promise<void>;
  onFlagUserClaim: (userId: string) => Promise<void>;
  onDisableUser: (userId: string) => Promise<void>;
}

export function InvestigationPanel({
  detail,
  loading,
  writebackEnabled,
  actionFeedback,
  onClose,
  onUpdateAlertState,
  onRevokeSessions,
  onFlagUserClaim,
  onDisableUser,
}: InvestigationPanelProps) {
  if (!detail && !loading) {
    return null;
  }

  return (
    <aside
      data-testid="investigation-panel"
      className="fixed inset-y-0 right-0 z-40 flex w-full max-w-xl flex-col border-l border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
    >
      <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-800">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-5 w-5 text-amber-500" />
          <h2 className="text-base font-semibold">
            {detail ? `Investigate: ${detail.user.external_uid}` : 'Loading Investigation...'}
          </h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close investigation panel"
          className="rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {loading || !detail ? (
        <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
          Loading user telemetry and risk graph...
        </div>
      ) : (
        <div className="flex-1 space-y-6 overflow-y-auto p-5 text-sm">
          {/* Risk summary header */}
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950">
            <div className="flex items-center justify-between">
              <div>
                <div className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Risk Score
                </div>
                <div className="mt-1 flex items-center gap-2">
                  <span className="text-2xl font-bold">{detail.user.current_risk}</span>
                  <span
                    className="rounded-full px-2.5 py-0.5 text-xs font-semibold text-white"
                    style={{ backgroundColor: RISK_COLORS[detail.user.current_status] }}
                  >
                    {detail.user.current_status}
                  </span>
                </div>
              </div>
              <div className="text-right text-xs text-slate-500 dark:text-slate-400">
                <div>Blast Radius: {detail.blast_radius.nodes.length} nodes</div>
                <div>Edges: {detail.blast_radius.edges_count}</div>
                <div>Sessions: {detail.sessions.length}</div>
              </div>
            </div>

            {writebackEnabled && (
              <div className="mt-3 flex flex-wrap gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
                <button
                  type="button"
                  onClick={() => void onRevokeSessions(detail.user.external_uid)}
                  className="rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-700"
                >
                  Revoke Sessions
                </button>
                <button
                  type="button"
                  onClick={() => void onFlagUserClaim(detail.user.external_uid)}
                  className="rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-700"
                >
                  Flag Custom Claim
                </button>
                <button
                  type="button"
                  onClick={() => void onDisableUser(detail.user.external_uid)}
                  className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-700"
                >
                  Disable User
                </button>
              </div>
            )}

            {actionFeedback && (
              <div className="mt-2 rounded bg-teal-50 px-2.5 py-1.5 text-xs text-teal-800 dark:bg-teal-950 dark:text-teal-200">
                {actionFeedback}
              </div>
            )}
          </div>

          {/* Plain-English reasons */}
          <section>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
              Risk Reasons ({detail.reasons.length})
            </h3>
            {detail.reasons.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No active risk signals recorded for this user.
              </p>
            ) : (
              <ul data-testid="investigation-reasons" className="space-y-2">
                {detail.reasons.map((r, idx) => (
                  <li
                    key={`${r.detector}-${r.signal}-${String(idx)}`}
                    className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-950"
                  >
                    <div className="flex items-center justify-between text-xs font-medium">
                      <span>{r.detector}</span>
                      <span className="text-amber-600 dark:text-amber-400">
                        p={Math.round(r.decayed_probability * 100)}%
                      </span>
                    </div>
                    <p className="mt-1 text-slate-700 dark:text-slate-300">{r.summary}</p>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {/* Alerts for this user */}
          <section>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
              Alerts ({detail.alerts.length})
            </h3>
            {detail.alerts.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">No alerts triggered.</p>
            ) : (
              <div className="space-y-2">
                {detail.alerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <div className="font-medium">{alert.title}</div>
                        <div className="text-xs text-slate-500 dark:text-slate-400">
                          {alert.rule_or_detector} · {alert.severity} · {alert.state}
                        </div>
                        {alert.plain_summary && (
                          <p
                            data-testid="alert-plain-summary"
                            className="mt-1 text-xs text-slate-600 dark:text-slate-300"
                          >
                            {alert.plain_summary}
                          </p>
                        )}
                      </div>
                      <div className="flex gap-1.5">
                        {alert.state !== 'resolved' && (
                          <button
                            type="button"
                            onClick={() => void onUpdateAlertState(alert.id, 'resolved')}
                            className="rounded bg-teal-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-teal-700"
                          >
                            Resolve
                          </button>
                        )}
                        {alert.state !== 'false_positive' && (
                          <button
                            type="button"
                            onClick={() => void onUpdateAlertState(alert.id, 'false_positive')}
                            className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                          >
                            Mark False Positive
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Devices & Locations */}
          <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Devices ({detail.devices.length})
              </h3>
              <ul className="space-y-1.5 text-xs">
                {detail.devices.map((d) => (
                  <li
                    key={d.id}
                    className="rounded border border-slate-200 p-2 dark:border-slate-800"
                  >
                    <div className="font-mono text-[11px]">{d.device_key}</div>
                    <div className="text-slate-500 dark:text-slate-400">
                      {[d.ua_browser, d.ua_os, d.ua_device_class].filter(Boolean).join(' · ') ||
                        'Unknown UA'}
                    </div>
                    {(d.last_city || d.last_country) && (
                      <div className="text-slate-500 dark:text-slate-400">
                        {[d.last_city, d.last_country].filter(Boolean).join(', ')}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                Locations & Resources
              </h3>
              <ul className="space-y-1.5 text-xs">
                {detail.locations.map((loc) => (
                  <li
                    key={loc.id}
                    className="rounded border border-slate-200 p-2 dark:border-slate-800"
                  >
                    <div>{[loc.city, loc.country].filter(Boolean).join(', ') || 'Unknown Geo'}</div>
                    <div className="text-slate-500 dark:text-slate-400">
                      {loc.asn ? `AS${String(loc.asn)}` : 'ASN unknown'}{' '}
                      {loc.isp ? `· ${loc.isp}` : ''}
                    </div>
                  </li>
                ))}
                {detail.resources.map((res) => (
                  <li
                    key={res.id}
                    className="rounded border border-slate-200 p-2 dark:border-slate-800"
                  >
                    <div className="font-mono">{res.name}</div>
                    <div className="text-slate-500 dark:text-slate-400">
                      Sensitivity: {res.sensitivity}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          </section>

          {/* Last 100 events timeline */}
          <section>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
              Event Timeline (Last {detail.events.length})
            </h3>
            <div className="max-h-64 space-y-1 overflow-y-auto rounded-lg border border-slate-200 p-2 text-xs dark:border-slate-800">
              {detail.events.map((ev) => (
                <div
                  key={ev.id}
                  className="flex items-center justify-between gap-2 border-b border-slate-100 py-1.5 last:border-b-0 dark:border-slate-800"
                >
                  <div>
                    <span className="font-medium">{ev.type}</span>
                    {ev.resource && <span className="ml-2 font-mono">{ev.resource}</span>}
                    {ev.city && (
                      <span className="ml-2 text-slate-500 dark:text-slate-400">({ev.city})</span>
                    )}
                  </div>
                  <div className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {new Date(ev.ts).toLocaleTimeString()}
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </aside>
  );
}
