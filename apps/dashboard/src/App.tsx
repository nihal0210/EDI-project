import { useCallback, useEffect, useState } from 'react';
import type {
  AlertSeverity,
  AlertState,
  ApiKeyKind,
  EntityType,
  ProjectSettings,
  WebhookEventType,
} from '@watchtower/shared';
import {
  Activity,
  Bell,
  FileBarChart2,
  KeyRound,
  Lock,
  LogOut,
  Moon,
  Network,
  Plus,
  Settings,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { InvestigationPanel } from './components/InvestigationPanel.js';
import {
  connectProjectWebSocket,
  dashboardApi,
  type AdminUserDto,
  type AlertItemDto,
  type ApiKeyDto,
  type ContentProtectionResponseDto,
  type GraphNodeDto,
  type GraphResponseDto,
  type OverviewResponseDto,
  type ProjectSummaryDto,
  type RealtimeWsEvent,
  type UserInvestigationDto,
  type WebhookItemDto,
  type WeeklyReportDto,
  type WritebackStatusDto,
} from './lib/api.js';
import { AlertsPage } from './pages/AlertsPage.js';
import { ContentProtectionPage } from './pages/ContentProtectionPage.js';
import { GraphExplorerPage } from './pages/GraphExplorerPage.js';
import { LoginPage } from './pages/LoginPage.js';
import { OnboardingPage } from './pages/OnboardingPage.js';
import { OverviewPage } from './pages/OverviewPage.js';
import { ReportsPage } from './pages/ReportsPage.js';
import { SettingsPage } from './pages/SettingsPage.js';

type ActiveTab =
  'overview' | 'graph' | 'alerts' | 'content' | 'reports' | 'onboarding' | 'settings';

export function App() {
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    return window.localStorage.getItem('watchtower_theme') === 'dark';
  });
  const [authChecked, setAuthChecked] = useState(false);
  const [admin, setAdmin] = useState<AdminUserDto | null>(null);
  const [projects, setProjects] = useState<ProjectSummaryDto[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');

  const [newProjectOpen, setNewProjectOpen] = useState(false);
  const [newProjectName, setNewProjectName] = useState('');
  const [lastCreatedRawKey, setLastCreatedRawKey] = useState<string | null>(null);

  const [overview, setOverview] = useState<OverviewResponseDto | null>(null);
  const [graph, setGraph] = useState<GraphResponseDto | null>(null);
  const [alerts, setAlerts] = useState<AlertItemDto[]>([]);
  const [keys, setKeys] = useState<ApiKeyDto[]>([]);
  const [settings, setSettings] = useState<ProjectSettings | null>(null);
  const [webhooks, setWebhooks] = useState<WebhookItemDto[]>([]);
  const [writebackStatus, setWritebackStatus] = useState<WritebackStatusDto | null>(null);
  const [contentProtection, setContentProtection] = useState<ContentProtectionResponseDto | null>(
    null,
  );
  const [reports, setReports] = useState<WeeklyReportDto[]>([]);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [wsLive, setWsLive] = useState(false);

  // Graph Explorer state
  const [minRisk, setMinRisk] = useState<number>(30);
  const [userFilter, setUserFilter] = useState<string>('');
  const [selectedEntityTypes, setSelectedEntityTypes] = useState<EntityType[]>([]);
  const [replayAt, setReplayAt] = useState<string | null>(null);
  const [expandNodeId, setExpandNodeId] = useState<string | undefined>(undefined);

  // Alerts filters
  const [alertStateFilter, setAlertStateFilter] = useState<AlertState | ''>('');
  const [alertSeverityFilter, setAlertSeverityFilter] = useState<AlertSeverity | ''>('');

  // Investigation drawer
  const [investigatedUid, setInvestigatedUid] = useState<string | null>(null);
  const [investigationDetail, setInvestigationDetail] = useState<UserInvestigationDto | null>(null);
  const [investigationLoading, setInvestigationLoading] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    window.localStorage.setItem('watchtower_theme', darkMode ? 'dark' : 'light');
  }, [darkMode]);

  useEffect(() => {
    let active = true;
    dashboardApi
      .me()
      .then((res) => {
        if (!active) return;
        setAdmin(res.admin);
        setProjects(res.projects);
        setActiveProjectId((prev) => prev ?? res.projects[0]?.id ?? null);
      })
      .catch(() => {
        if (!active) return;
        setAdmin(null);
      })
      .finally(() => {
        if (active) setAuthChecked(true);
      });
    return () => {
      active = false;
    };
  }, []);

  const refreshOverview = useCallback(async (projectId: string) => {
    const data = await dashboardApi.getOverview(projectId);
    setOverview(data);
  }, []);

  const refreshGraph = useCallback(
    async (projectId: string) => {
      const data = replayAt
        ? await dashboardApi.getGraph(projectId, { at: replayAt })
        : await dashboardApi.getGraph(projectId, {
            min_risk: minRisk,
            user: userFilter.trim() || undefined,
            entity_types: selectedEntityTypes.length > 0 ? selectedEntityTypes : undefined,
            expand: expandNodeId,
          });
      setGraph(data);
    },
    [replayAt, minRisk, userFilter, selectedEntityTypes, expandNodeId],
  );

  const refreshAlerts = useCallback(
    async (projectId: string) => {
      const res = await dashboardApi.listAlerts(projectId, {
        state: alertStateFilter || undefined,
        severity: alertSeverityFilter || undefined,
      });
      setAlerts(res.alerts);
    },
    [alertStateFilter, alertSeverityFilter],
  );

  const refreshProjectConfig = useCallback(async (projectId: string) => {
    const [kRes, sRes, wRes, wbRes, cpRes, repRes] = await Promise.all([
      dashboardApi.listKeys(projectId),
      dashboardApi.getSettings(projectId),
      dashboardApi.listWebhooks(projectId),
      dashboardApi.getWritebackStatus(projectId),
      dashboardApi.getContentProtection(projectId),
      dashboardApi.listReports(projectId),
    ]);
    setKeys(kRes.keys);
    setSettings(sRes.settings);
    setWebhooks(wRes.webhooks);
    setWritebackStatus(wbRes);
    setContentProtection(cpRes);
    setReports(repRes.reports);
  }, []);

  useEffect(() => {
    if (!activeProjectId || !admin) return;
    void refreshOverview(activeProjectId);
    void refreshProjectConfig(activeProjectId);
  }, [activeProjectId, admin, refreshOverview, refreshProjectConfig]);

  useEffect(() => {
    if (!activeProjectId || !admin) return;
    void refreshGraph(activeProjectId);
  }, [activeProjectId, admin, refreshGraph]);

  useEffect(() => {
    if (!activeProjectId || !admin) return;
    void refreshAlerts(activeProjectId);
  }, [activeProjectId, admin, refreshAlerts]);

  // Fallback quick sync while waiting for first onboarding event
  useEffect(() => {
    if (!activeProjectId || !admin || overview?.connected) return;
    const timer = window.setInterval(() => {
      void refreshOverview(activeProjectId);
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [activeProjectId, admin, overview?.connected, refreshOverview]);

  const loadInvestigation = useCallback(async (projectId: string, uid: string) => {
    setInvestigatedUid(uid);
    setInvestigationLoading(true);
    setActionFeedback(null);
    try {
      const detail = await dashboardApi.getUserDetail(projectId, uid);
      setInvestigationDetail(detail);
    } finally {
      setInvestigationLoading(false);
    }
  }, []);

  // Live project WebSocket updates
  useEffect(() => {
    if (!activeProjectId || !admin) return;

    const handleRealtimeEvent = (evt: RealtimeWsEvent) => {
      if (evt.project_id !== activeProjectId) return;

      if (evt.type === 'graph_update') {
        if (!replayAt) {
          setGraph((prev) => {
            if (!prev) return prev;
            const nodeMap = new Map(prev.nodes.map((n) => [n.id, n]));
            for (const n of evt.nodes) nodeMap.set(n.id, n);
            const edgeMap = new Map(prev.edges.map((e) => [e.id, e]));
            for (const e of evt.edges) edgeMap.set(e.id, e);
            return { ...prev, nodes: [...nodeMap.values()], edges: [...edgeMap.values()] };
          });
          void refreshGraph(activeProjectId);
        }
        void refreshOverview(activeProjectId);
      } else if (evt.type === 'risk_update') {
        if (!replayAt) {
          setGraph((prev) => {
            if (!prev) return prev;
            const nextNodes = prev.nodes.map((node) =>
              node.type === 'USER' && node.label === evt.user
                ? { ...node, risk: evt.score, status: evt.status }
                : node,
            );
            return { ...prev, nodes: nextNodes };
          });
          void refreshGraph(activeProjectId);
        }
        void refreshOverview(activeProjectId);
        void dashboardApi.getContentProtection(activeProjectId).then(setContentProtection);
        if (investigatedUid === evt.user) {
          void loadInvestigation(activeProjectId, evt.user);
        }
      } else {
        void refreshAlerts(activeProjectId);
        void refreshOverview(activeProjectId);
        void dashboardApi.getContentProtection(activeProjectId).then(setContentProtection);
        if (investigatedUid) {
          void loadInvestigation(activeProjectId, investigatedUid);
        }
      }
    };

    return connectProjectWebSocket(activeProjectId, handleRealtimeEvent, setWsLive);
  }, [
    activeProjectId,
    admin,
    replayAt,
    investigatedUid,
    refreshGraph,
    refreshOverview,
    refreshAlerts,
    loadInvestigation,
  ]);

  const handleLogin = async (email: string, password: string) => {
    const res = await dashboardApi.login(email, password);
    setAdmin(res.admin);
    setProjects(res.projects);
    setActiveProjectId(res.projects[0]?.id ?? null);
  };

  const handleLogout = async () => {
    await dashboardApi.logout();
    setAdmin(null);
    setProjects([]);
    setActiveProjectId(null);
    setOverview(null);
    setGraph(null);
  };

  const handleCreateProject = async () => {
    const trimmed = newProjectName.trim();
    if (!trimmed) return;
    const created = await dashboardApi.createProject(trimmed);
    setProjects((prev) => [...prev, created.project]);
    setActiveProjectId(created.project.id);
    setLastCreatedRawKey(created.keys.pk);
    setNewProjectName('');
    setNewProjectOpen(false);
    setActiveTab('onboarding');
  };

  const handleSelectGraphNode = (node: GraphNodeDto) => {
    if (!activeProjectId) return;
    if (node.type === 'USER') {
      void loadInvestigation(activeProjectId, node.label);
    }
  };

  const handleUpdateAlertState = async (alertId: string, state: AlertState) => {
    if (!activeProjectId) return;
    await dashboardApi.updateAlertState(activeProjectId, alertId, state);
    await Promise.all([
      refreshAlerts(activeProjectId),
      refreshOverview(activeProjectId),
      refreshProjectConfig(activeProjectId),
    ]);
    if (investigatedUid) {
      await loadInvestigation(activeProjectId, investigatedUid);
    }
  };

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-slate-500">
        Checking Watchtower session...
      </div>
    );
  }

  if (!admin) {
    return (
      <LoginPage
        darkMode={darkMode}
        onToggleDarkMode={() => {
          setDarkMode((prev) => !prev);
        }}
        onLogin={handleLogin}
      />
    );
  }

  const activeProject = projects.find((p) => p.id === activeProjectId) ?? null;

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Top Navigation Bar */}
      <header className="border-b border-slate-200 bg-white px-5 py-3 dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2 font-bold">
              <ShieldCheck className="h-5 w-5 text-teal-500" />
              <span>Watchtower</span>
            </div>

            <div className="flex items-center gap-2">
              <select
                aria-label="Active Project"
                value={activeProjectId ?? ''}
                onChange={(e) => {
                  setReplayAt(null);
                  setExpandNodeId(undefined);
                  setInvestigatedUid(null);
                  setInvestigationDetail(null);
                  setActiveProjectId(e.target.value);
                }}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium dark:border-slate-700 dark:bg-slate-950"
              >
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={() => {
                  setNewProjectOpen((prev) => !prev);
                }}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
              >
                <Plus className="h-3.5 w-3.5" />
                New Project
              </button>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <span
              className={`rounded-full px-2.5 py-0.5 font-medium ${
                wsLive
                  ? 'bg-teal-100 text-teal-800 dark:bg-teal-950 dark:text-teal-300'
                  : 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
              }`}
            >
              {wsLive ? 'WS Live' : 'WS Reconnecting'}
            </span>
            <span className="hidden text-slate-500 sm:inline dark:text-slate-400">
              {admin.email}
            </span>
            <button
              type="button"
              aria-label="Toggle dark mode"
              onClick={() => {
                setDarkMode((prev) => !prev);
              }}
              className="rounded-lg border border-slate-300 p-1.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button
              type="button"
              onClick={() => {
                void handleLogout();
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            >
              <LogOut className="h-3.5 w-3.5" />
              Logout
            </button>
          </div>
        </div>

        {newProjectOpen && (
          <div className="mx-auto mt-3 flex max-w-7xl items-center gap-2 border-t border-slate-100 pt-3 dark:border-slate-800">
            <input
              type="text"
              placeholder="New project name (e.g. Storefront Prod)"
              value={newProjectName}
              onChange={(e) => {
                setNewProjectName(e.target.value);
              }}
              className="w-72 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
            />
            <button
              type="button"
              onClick={() => {
                void handleCreateProject();
              }}
              className="rounded-lg bg-teal-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-teal-700"
            >
              Create Project
            </button>
          </div>
        )}

        {/* Navigation Tabs */}
        <nav className="mx-auto mt-3 flex max-w-7xl flex-wrap gap-1">
          {(
            [
              ['overview', 'Overview', Activity],
              ['graph', 'Graph Explorer', Network],
              ['alerts', 'Alerts', Bell],
              ['content', 'Content Protection', Lock],
              ['reports', 'Reports', FileBarChart2],
              ['onboarding', 'Onboarding & Keys', KeyRound],
              ['settings', 'Settings & Webhooks', Settings],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              data-testid={`nav-${id}`}
              onClick={() => {
                setActiveTab(id);
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                activeTab === id
                  ? 'bg-teal-600 text-white'
                  : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
            </button>
          ))}
        </nav>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 p-5">
        {!activeProjectId || !activeProject ? (
          <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm dark:border-slate-800 dark:bg-slate-900">
            Create your first Watchtower project to get started.
          </div>
        ) : activeTab === 'overview' ? (
          <OverviewPage
            overview={overview}
            onInvestigateUser={(uid) => {
              void loadInvestigation(activeProjectId, uid);
            }}
          />
        ) : activeTab === 'graph' ? (
          <GraphExplorerPage
            graph={graph}
            darkMode={darkMode}
            minRisk={minRisk}
            userFilter={userFilter}
            selectedEntityTypes={selectedEntityTypes}
            replayAt={replayAt}
            onChangeMinRisk={setMinRisk}
            onChangeUserFilter={setUserFilter}
            onToggleEntityType={(t) => {
              setSelectedEntityTypes((prev) =>
                prev.includes(t) ? prev.filter((x) => x !== t) : [...prev, t],
              );
            }}
            onChangeReplayAt={setReplayAt}
            onRefresh={() => {
              void refreshGraph(activeProjectId);
            }}
            onSelectNode={handleSelectGraphNode}
            onExpandNode={(nodeId) => {
              setExpandNodeId(nodeId);
            }}
          />
        ) : activeTab === 'alerts' ? (
          <AlertsPage
            alerts={alerts}
            stateFilter={alertStateFilter}
            severityFilter={alertSeverityFilter}
            onChangeStateFilter={setAlertStateFilter}
            onChangeSeverityFilter={setAlertSeverityFilter}
            onUpdateAlertState={handleUpdateAlertState}
            onInvestigateUser={(uid) => {
              void loadInvestigation(activeProjectId, uid);
            }}
          />
        ) : activeTab === 'content' ? (
          <ContentProtectionPage
            data={contentProtection}
            settings={settings}
            onSaveSettings={async (next: ProjectSettings) => {
              const res = await dashboardApi.updateSettings(activeProjectId, next);
              setSettings(res.settings);
              await refreshProjectConfig(activeProjectId);
            }}
            onUpdateAlertState={handleUpdateAlertState}
            onInvestigateUser={(uid) => {
              void loadInvestigation(activeProjectId, uid);
            }}
          />
        ) : activeTab === 'reports' ? (
          <ReportsPage
            reports={reports}
            generating={generatingReport}
            onGenerateReport={async () => {
              setGeneratingReport(true);
              try {
                await dashboardApi.generateReport(activeProjectId, 7);
                const list = await dashboardApi.listReports(activeProjectId);
                setReports(list.reports);
              } finally {
                setGeneratingReport(false);
              }
            }}
            onInvestigateUser={(uid) => {
              void loadInvestigation(activeProjectId, uid);
            }}
          />
        ) : activeTab === 'onboarding' ? (
          <OnboardingPage
            projectId={activeProjectId}
            projectName={activeProject.name}
            connected={overview?.connected ?? false}
            totalEvents={overview?.total_events ?? 0}
            keys={keys}
            lastCreatedRawKey={lastCreatedRawKey}
            onCreateKey={async (kind: ApiKeyKind, origins: string[]) => {
              const res = await dashboardApi.createKey(activeProjectId, kind, origins);
              setLastCreatedRawKey(res.raw_key);
              await refreshProjectConfig(activeProjectId);
            }}
            onRevokeKey={async (keyId: string) => {
              await dashboardApi.revokeKey(activeProjectId, keyId);
              await refreshProjectConfig(activeProjectId);
            }}
          />
        ) : (
          <SettingsPage
            settings={settings}
            webhooks={webhooks}
            writebackStatus={writebackStatus}
            onSaveSettings={async (next: ProjectSettings) => {
              const res = await dashboardApi.updateSettings(activeProjectId, next);
              setSettings(res.settings);
              await refreshProjectConfig(activeProjectId);
            }}
            onSaveWritebackCredentials={async (input) => {
              const status = await dashboardApi.setWritebackCredentials(activeProjectId, input);
              setWritebackStatus(status);
              await refreshProjectConfig(activeProjectId);
            }}
            onClearWritebackCredentials={async () => {
              const status = await dashboardApi.clearWritebackCredentials(activeProjectId);
              setWritebackStatus(status);
            }}
            onCreateWebhook={async (input: { url: string; event_types: WebhookEventType[] }) => {
              await dashboardApi.createWebhook(activeProjectId, input);
              await refreshProjectConfig(activeProjectId);
            }}
            onTestWebhook={async (id: string) => {
              await dashboardApi.testWebhook(activeProjectId, id);
            }}
          />
        )}
      </main>

      <InvestigationPanel
        detail={investigationDetail}
        loading={investigationLoading}
        writebackEnabled={settings?.writeback_enabled ?? false}
        actionFeedback={actionFeedback}
        onClose={() => {
          setInvestigatedUid(null);
          setInvestigationDetail(null);
        }}
        onUpdateAlertState={handleUpdateAlertState}
        onRevokeSessions={async (uid: string) => {
          try {
            const res = await dashboardApi.revokeUserSessions(activeProjectId ?? '', uid);
            setActionFeedback(`Revoked refresh tokens for ${uid} (before ${res.revoked_before})`);
          } catch (err) {
            setActionFeedback(err instanceof Error ? err.message : 'Revoke sessions failed');
          }
        }}
        onFlagUserClaim={async (uid: string) => {
          try {
            const res = await dashboardApi.setUserCustomClaim(activeProjectId ?? '', uid, {
              watchtower_flagged: true,
            });
            setActionFeedback(`Updated custom claims for ${uid}: ${JSON.stringify(res.claims)}`);
          } catch (err) {
            setActionFeedback(err instanceof Error ? err.message : 'Set custom claim failed');
          }
        }}
        onDisableUser={async (uid: string) => {
          try {
            await dashboardApi.disableUser(activeProjectId ?? '', uid);
            setActionFeedback(`Disabled Firebase user ${uid}`);
          } catch (err) {
            setActionFeedback(err instanceof Error ? err.message : 'Disable user failed');
          }
        }}
      />
    </div>
  );
}
