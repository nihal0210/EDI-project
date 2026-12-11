import { useState, type SyntheticEvent } from 'react';
import {
  LLM_PROVIDERS,
  type LlmProvider,
  type ProjectSettings,
  type WebhookEventType,
} from '@watchtower/shared';
import type { WebhookItemDto, WritebackStatusDto } from '../lib/api.js';

export interface SettingsPageProps {
  settings: ProjectSettings | null;
  webhooks: WebhookItemDto[];
  writebackStatus: WritebackStatusDto | null;
  onSaveSettings: (settings: ProjectSettings) => Promise<void>;
  onSaveWritebackCredentials: (input: {
    service_account_json?: string;
    firebase_project_id?: string | null;
  }) => Promise<void>;
  onClearWritebackCredentials: () => Promise<void>;
  onCreateWebhook: (input: { url: string; event_types: WebhookEventType[] }) => Promise<void>;
  onTestWebhook: (id: string) => Promise<void>;
}

const WEBHOOK_TYPES: WebhookEventType[] = [
  'high_risk_login',
  'scraping_suspected',
  'device_limit_exceeded',
  'account_sharing_suspected',
  'risk_status_changed',
];

export function SettingsPage({
  settings,
  webhooks,
  writebackStatus,
  onSaveSettings,
  onSaveWritebackCredentials,
  onClearWritebackCredentials,
  onCreateWebhook,
  onTestWebhook,
}: SettingsPageProps) {
  const [webhookUrl, setWebhookUrl] = useState('');
  const [selectedEvents, setSelectedEvents] = useState<WebhookEventType[]>(['high_risk_login']);
  const [firebaseProjectId, setFirebaseProjectId] = useState(
    writebackStatus?.writeback_firebase_project_id ?? '',
  );
  const [serviceAccountJson, setServiceAccountJson] = useState('');
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [errorNotice, setErrorNotice] = useState<string | null>(null);

  if (!settings) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
        Loading project settings...
      </div>
    );
  }

  const handleToggleSetting = async (next: ProjectSettings) => {
    await onSaveSettings(next);
    setSavedNotice('Settings saved');
    window.setTimeout(() => {
      setSavedNotice(null);
    }, 1800);
  };

  const handleAddWebhook = async (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!webhookUrl.trim()) return;
    await onCreateWebhook({ url: webhookUrl.trim(), event_types: selectedEvents });
    setWebhookUrl('');
    setSavedNotice('Webhook endpoint added');
    window.setTimeout(() => {
      setSavedNotice(null);
    }, 1800);
  };

  const handleSaveWriteback = async (e: SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorNotice(null);
    try {
      await onSaveWritebackCredentials({
        ...(serviceAccountJson.trim() ? { service_account_json: serviceAccountJson.trim() } : {}),
        firebase_project_id: firebaseProjectId.trim() ? firebaseProjectId.trim() : null,
      });
      setServiceAccountJson('');
      setSavedNotice('Firebase write-back credentials updated');
      window.setTimeout(() => {
        setSavedNotice(null);
      }, 1800);
    } catch (err) {
      setErrorNotice(err instanceof Error ? err.message : 'Failed to save write-back credentials');
    }
  };

  return (
    <div className="space-y-6">
      {savedNotice && (
        <div className="rounded-lg border border-teal-300 bg-teal-50 px-4 py-2 text-xs font-medium text-teal-800 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200">
          {savedNotice}
        </div>
      )}
      {errorNotice && (
        <div className="rounded-lg border border-red-300 bg-red-50 px-4 py-2 text-xs font-medium text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200">
          {errorNotice}
        </div>
      )}

      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h3 className="mb-4 text-base font-semibold">Detection & Response Settings</h3>
        <div className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-2">
          <label className="flex items-center justify-between rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <span>Store Raw IPs</span>
            <input
              type="checkbox"
              checked={settings.privacy.store_raw_ip}
              onChange={(e) =>
                void handleToggleSetting({
                  ...settings,
                  privacy: { ...settings.privacy, store_raw_ip: e.target.checked },
                })
              }
            />
          </label>

          <label className="flex items-center justify-between rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <span>Firebase Write-Back (Revoke Sessions / Disable User)</span>
            <input
              type="checkbox"
              checked={settings.writeback_enabled}
              onChange={(e) =>
                void handleToggleSetting({ ...settings, writeback_enabled: e.target.checked })
              }
            />
          </label>

          <label className="flex items-center justify-between rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <span>Webhooks Enabled</span>
            <input
              type="checkbox"
              checked={settings.webhooks_enabled}
              onChange={(e) =>
                void handleToggleSetting({ ...settings, webhooks_enabled: e.target.checked })
              }
            />
          </label>

          <div className="flex items-center justify-between rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <span>LLM Summary Provider</span>
            <select
              aria-label="LLM Summary Provider"
              value={settings.llm_provider}
              onChange={(e) => {
                void handleToggleSetting({
                  ...settings,
                  llm_provider: e.target.value as LlmProvider,
                });
              }}
              className="rounded border border-slate-300 bg-white px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-950"
            >
              {LLM_PROVIDERS.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center justify-between rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <span>R1 Failed Login Count Threshold</span>
            <select
              aria-label="R1 Failed Login Count Threshold"
              value={settings.thresholds.r1_repeated_failed_logins.count}
              onChange={(e) => {
                void handleToggleSetting({
                  ...settings,
                  thresholds: {
                    ...settings.thresholds,
                    r1_repeated_failed_logins: {
                      ...settings.thresholds.r1_repeated_failed_logins,
                      count: Number(e.target.value),
                    },
                  },
                });
              }}
              className="rounded border border-slate-300 bg-white px-2 py-1 font-mono text-xs font-bold dark:border-slate-700 dark:bg-slate-950"
            >
              {[1, 2, 3, 4, 5, 7, 10].map((cnt) => (
                <option key={cnt} value={cnt}>
                  {cnt} failures
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Firebase Write-Back Credentials */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-base font-semibold">Firebase Write-Back Credentials</h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Optional Admin SDK credentials encrypted at rest. Used only when Write-Back is
              enabled.
            </p>
          </div>
          <span
            className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
              writebackStatus?.credentials_status.configured
                ? 'bg-teal-100 text-teal-800 dark:bg-teal-950 dark:text-teal-300'
                : 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
            }`}
          >
            {writebackStatus?.credentials_status.configured
              ? `Configured (${writebackStatus.credentials_status.mode})`
              : 'Not Configured'}
          </span>
        </div>

        <form onSubmit={(e) => void handleSaveWriteback(e)} className="space-y-3 text-xs">
          <div>
            <label className="mb-1 block font-medium">
              Firebase Project ID (optional / emulator)
            </label>
            <input
              type="text"
              placeholder={
                writebackStatus?.credentials_status.firebase_project_id ?? 'watchtower-demo-victim'
              }
              value={firebaseProjectId}
              onChange={(e) => {
                setFirebaseProjectId(e.target.value);
              }}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
            />
          </div>

          <div>
            <label className="mb-1 block font-medium">
              Service Account JSON (encrypted before storage, never returned in API responses)
            </label>
            <textarea
              rows={3}
              placeholder='{"type":"service_account","project_id":"...","client_email":"...","private_key":"..."}'
              value={serviceAccountJson}
              onChange={(e) => {
                setServiceAccountJson(e.target.value);
              }}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-950"
            />
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="submit"
              className="rounded-lg bg-teal-600 px-3.5 py-1.5 font-semibold text-white hover:bg-teal-700"
            >
              Save Write-Back Config
            </button>
            {writebackStatus?.credentials_status.mode === 'project_credentials' && (
              <button
                type="button"
                onClick={() => void onClearWritebackCredentials()}
                className="rounded-lg border border-slate-300 px-3 py-1.5 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
              >
                Clear Stored Service Account
              </button>
            )}
          </div>
        </form>
      </div>

      {/* Webhooks */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h3 className="mb-4 text-base font-semibold">Webhook Endpoints</h3>
        <form onSubmit={(e) => void handleAddWebhook(e)} className="mb-4 space-y-3">
          <div className="flex flex-wrap gap-2">
            <input
              type="url"
              required
              placeholder="https://your-app.example.com/watchtower/webhook"
              value={webhookUrl}
              onChange={(e) => {
                setWebhookUrl(e.target.value);
              }}
              className="min-w-64 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            />
            <button
              type="submit"
              className="rounded-lg bg-teal-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-teal-700"
            >
              Add Webhook
            </button>
          </div>
          <div className="flex flex-wrap gap-2 text-xs">
            {WEBHOOK_TYPES.map((ev) => (
              <label key={ev} className="inline-flex items-center gap-1">
                <input
                  type="checkbox"
                  checked={selectedEvents.includes(ev)}
                  onChange={(e) => {
                    setSelectedEvents((prev) =>
                      e.target.checked ? [...prev, ev] : prev.filter((x) => x !== ev),
                    );
                  }}
                />
                <span className="font-mono">{ev}</span>
              </label>
            ))}
          </div>
        </form>

        <div className="space-y-2 text-xs">
          {webhooks.map((w) => (
            <div
              key={w.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800"
            >
              <div>
                <div className="font-mono font-medium">{w.url}</div>
                <div className="text-slate-500 dark:text-slate-400">
                  Events: {w.event_types.join(', ') || 'All'}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void onTestWebhook(w.id)}
                className="rounded border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
              >
                Send Test Event
              </button>
            </div>
          ))}
          {webhooks.length === 0 && (
            <p className="text-slate-500 dark:text-slate-400">No webhooks configured yet.</p>
          )}
        </div>
      </div>
    </div>
  );
}
