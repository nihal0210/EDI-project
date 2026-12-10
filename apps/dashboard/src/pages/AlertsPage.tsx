import { useState } from 'react';
import type { AlertSeverity, AlertState } from '@watchtower/shared';
import type { AlertItemDto } from '../lib/api.js';

export interface AlertsPageProps {
  alerts: AlertItemDto[];
  stateFilter: AlertState | '';
  severityFilter: AlertSeverity | '';
  onChangeStateFilter: (state: AlertState | '') => void;
  onChangeSeverityFilter: (severity: AlertSeverity | '') => void;
  onUpdateAlertState: (alertId: string, state: AlertState) => Promise<void>;
  onInvestigateUser: (externalUid: string) => void;
}

export function AlertsPage({
  alerts,
  stateFilter,
  severityFilter,
  onChangeStateFilter,
  onChangeSeverityFilter,
  onUpdateAlertState,
  onInvestigateUser,
}: AlertsPageProps) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);

  const toggleSelected = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const applyBulkState = async (state: AlertState) => {
    for (const id of selectedIds) {
      await onUpdateAlertState(id, state);
    }
    setSelectedIds([]);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Filter alerts by state"
            value={stateFilter}
            onChange={(e) => {
              onChangeStateFilter(e.target.value as AlertState | '');
            }}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="">All States</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>

          <select
            aria-label="Filter alerts by severity"
            value={severityFilter}
            onChange={(e) => {
              onChangeSeverityFilter(e.target.value as AlertSeverity | '');
            }}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        {selectedIds.length > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500">{selectedIds.length} selected</span>
            <button
              type="button"
              onClick={() => void applyBulkState('resolved')}
              className="rounded-lg bg-teal-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-teal-700"
            >
              Mark Selected Resolved
            </button>
            <button
              type="button"
              onClick={() => void applyBulkState('false_positive')}
              className="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            >
              Mark Selected False Positive
            </button>
          </div>
        )}
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <tr>
              <th className="p-3" />
              <th className="p-3">Severity</th>
              <th className="p-3">Title</th>
              <th className="p-3">User</th>
              <th className="p-3">Detector</th>
              <th className="p-3">State</th>
              <th className="p-3">Created</th>
              <th className="p-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
            {alerts.map((a) => (
              <tr key={a.id} data-testid={`alert-row-${a.id}`}>
                <td className="p-3">
                  <input
                    type="checkbox"
                    checked={selectedIds.includes(a.id)}
                    onChange={() => {
                      toggleSelected(a.id);
                    }}
                  />
                </td>
                <td className="p-3 font-semibold uppercase">{a.severity}</td>
                <td className="p-3">{a.title}</td>
                <td className="p-3 font-mono">
                  {a.external_uid ? (
                    <button
                      type="button"
                      onClick={() => {
                        onInvestigateUser(a.external_uid ?? '');
                      }}
                      className="text-teal-600 underline dark:text-teal-400"
                    >
                      {a.external_uid}
                    </button>
                  ) : (
                    '-'
                  )}
                </td>
                <td className="p-3 font-mono">{a.rule_or_detector}</td>
                <td className="p-3 font-semibold">{a.state}</td>
                <td className="p-3 text-slate-500 dark:text-slate-400">
                  {new Date(a.created_at).toLocaleString()}
                </td>
                <td className="space-x-1.5 p-3 text-right">
                  {a.state !== 'resolved' && (
                    <button
                      type="button"
                      onClick={() => void onUpdateAlertState(a.id, 'resolved')}
                      className="rounded bg-teal-600 px-2 py-1 font-medium text-white hover:bg-teal-700"
                    >
                      Resolve
                    </button>
                  )}
                  {a.state !== 'false_positive' && (
                    <button
                      type="button"
                      onClick={() => void onUpdateAlertState(a.id, 'false_positive')}
                      className="rounded border border-slate-300 px-2 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                    >
                      False Positive
                    </button>
                  )}
                </td>
              </tr>
            ))}
            {alerts.length === 0 && (
              <tr>
                <td colSpan={8} className="p-6 text-center text-slate-500 dark:text-slate-400">
                  No alerts match the selected filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
