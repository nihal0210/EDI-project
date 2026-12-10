import { useState } from 'react';
import type { ApiKeyKind } from '@watchtower/shared';
import { CheckCircle2, Copy, KeyRound, Radio, Trash2 } from 'lucide-react';
import type { ApiKeyDto } from '../lib/api.js';

export interface OnboardingPageProps {
  projectId: string;
  projectName: string;
  connected: boolean;
  totalEvents: number;
  keys: ApiKeyDto[];
  lastCreatedRawKey: string | null;
  onCreateKey: (kind: ApiKeyKind, origins: string[]) => Promise<void>;
  onRevokeKey: (keyId: string) => Promise<void>;
}

export function OnboardingPage({
  projectId,
  projectName,
  connected,
  totalEvents,
  keys,
  lastCreatedRawKey,
  onCreateKey,
  onRevokeKey,
}: OnboardingPageProps) {
  const [kind, setKind] = useState<ApiKeyKind>('pk');
  const [originsText, setOriginsText] = useState('http://localhost:5173');
  const [copied, setCopied] = useState(false);

  const activePk = keys.find((k) => k.kind === 'pk' && !k.revoked_at);
  const displayKey = lastCreatedRawKey?.startsWith('pk_')
    ? lastCreatedRawKey
    : activePk
      ? `${activePk.prefix}...`
      : 'pk_your_publishable_key';

  const snippet = `import { Watchtower } from '@watchtower/sdk';

Watchtower.init({
  endpoint: '${window.location.origin}/v1/events',
  publishableKey: '${displayKey}',
});

Watchtower.track({ type: 'login_success', external_uid: currentUser.uid });`;

  const handleCopy = () => {
    void navigator.clipboard.writeText(snippet);
    setCopied(true);
    window.setTimeout(() => {
      setCopied(false);
    }, 1500);
  };

  return (
    <div className="space-y-6">
      {/* Live connection indicator */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div>
          <h2 className="text-lg font-semibold">Project Onboarding: {projectName}</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Project ID: <span className="font-mono">{projectId}</span>
          </p>
        </div>

        <div
          data-testid="onboarding-connection-status"
          className={`flex items-center gap-2 rounded-full px-4 py-1.5 text-sm font-semibold ${
            connected
              ? 'bg-teal-100 text-teal-800 dark:bg-teal-950 dark:text-teal-300'
              : 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'
          }`}
        >
          {connected ? (
            <>
              <CheckCircle2 className="h-4 w-4" />
              <span>Connected ({totalEvents} events received)</span>
            </>
          ) : (
            <>
              <Radio className="h-4 w-4 animate-pulse" />
              <span>Waiting for first event...</span>
            </>
          )}
        </div>
      </div>

      {/* SDK quickstart snippet */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h3 className="font-semibold">1. Install & Initialize SDK</h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Send events with your publishable key (pk_); live status flips to Connected when your
              first event arrives.
            </p>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            className="flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            <Copy className="h-3.5 w-3.5" />
            {copied ? 'Copied' : 'Copy Snippet'}
          </button>
        </div>

        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-4 font-mono text-xs text-slate-100">
          {snippet}
        </pre>
      </div>

      {/* API Keys Management */}
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <h3 className="mb-3 flex items-center gap-2 font-semibold">
          <KeyRound className="h-4 w-4 text-teal-500" />
          2. API Keys
        </h3>

        {lastCreatedRawKey && (
          <div
            data-testid="created-raw-key"
            className="mb-4 rounded-lg border border-teal-300 bg-teal-50 p-3 text-xs text-teal-900 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200"
          >
            <div className="font-semibold">New key created (copy now — shown only once):</div>
            <div className="mt-1 font-mono select-all">{lastCreatedRawKey}</div>
          </div>
        )}

        <div className="mb-4 flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="new-key-kind" className="mb-1 block text-xs font-medium">
              Key Type
            </label>
            <select
              id="new-key-kind"
              value={kind}
              onChange={(e) => {
                setKind(e.target.value as ApiKeyKind);
              }}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            >
              <option value="pk">Publishable (pk_)</option>
              <option value="sk">Secret (sk_)</option>
            </select>
          </div>
          {kind === 'pk' && (
            <div className="min-w-64 flex-1">
              <label htmlFor="new-key-origins" className="mb-1 block text-xs font-medium">
                Allowed Origins (comma-separated)
              </label>
              <input
                id="new-key-origins"
                value={originsText}
                onChange={(e) => {
                  setOriginsText(e.target.value);
                }}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
              />
            </div>
          )}
          <button
            type="button"
            onClick={() => {
              const origins =
                kind === 'pk'
                  ? originsText
                      .split(',')
                      .map((o) => o.trim())
                      .filter(Boolean)
                  : [];
              void onCreateKey(kind, origins);
            }}
            className="rounded-lg bg-teal-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-teal-700"
          >
            Generate Key
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <tr>
                <th className="py-2">Kind</th>
                <th className="py-2">Prefix</th>
                <th className="py-2">Allowed Origins</th>
                <th className="py-2">Status</th>
                <th className="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {keys.map((k) => (
                <tr key={k.id}>
                  <td className="py-2 font-mono">{k.kind}</td>
                  <td className="py-2 font-mono">{k.prefix}...</td>
                  <td className="py-2">{k.allowed_origins.join(', ') || 'Any'}</td>
                  <td className="py-2">
                    {k.revoked_at ? (
                      <span className="text-red-500">Revoked</span>
                    ) : (
                      <span className="text-teal-600 dark:text-teal-400">Active</span>
                    )}
                  </td>
                  <td className="py-2 text-right">
                    {!k.revoked_at && (
                      <button
                        type="button"
                        onClick={() => void onRevokeKey(k.id)}
                        className="inline-flex items-center gap-1 rounded px-2 py-1 text-red-600 hover:bg-red-50 dark:hover:bg-red-950"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
