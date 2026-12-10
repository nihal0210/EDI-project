import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronUp, Maximize2, Minimize2, ShieldAlert, X } from 'lucide-react';
import { getEdgeEndpoints, type GraphEdgeDto, type GraphNodeDto } from '../lib/api.js';
import { getNodeVisualSpec, statusFromRiskScore } from '../lib/graphStyles.js';

export interface GraphCanvasProps {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  darkMode: boolean;
  onSelectNode: (node: GraphNodeDto) => void;
}

interface UserActivityDetails {
  sessions: GraphNodeDto[];
  devices: GraphNodeDto[];
  ips: GraphNodeDto[];
  resources: GraphNodeDto[];
}

interface UserGraphSummary {
  eventCountByUser: Map<string, number>;
  detailsByUser: Map<string, UserActivityDetails>;
}

function getUserInitials(label: string): string {
  const parts = label
    .trim()
    .split(/[-_.@\s]+/)
    .filter((p) => p.length > 0);
  const first = parts[0];
  const second = parts[1];
  if (first && second) {
    return `${first.charAt(0)}${second.charAt(0)}`.toUpperCase();
  }
  const clean = label.replace(/[^a-zA-Z0-9]/g, '');
  if (clean.length >= 2) {
    return clean.slice(0, 2).toUpperCase();
  }
  return (clean || 'U').toUpperCase();
}

function formatResourceSummary(resources: readonly GraphNodeDto[]): string {
  const first = resources[0]?.label ?? '';
  if (resources.length <= 1) return first;
  if (resources.length === 2) {
    const second = resources[1]?.label ?? '';
    return `${first}, ${second}`;
  }
  const slashIdx = first.lastIndexOf('/');
  if (slashIdx > 0) {
    const prefix = first.slice(0, slashIdx + 1);
    const matchingPrefixCount = resources.filter((r) => r.label.startsWith(prefix)).length;
    if (matchingPrefixCount >= 2) {
      return `${first} .. (+${String(resources.length - 1)})`;
    }
  }
  return `${first} (+${String(resources.length - 1)} more)`;
}

function buildUserGraphSummary(
  nodes: readonly GraphNodeDto[],
  edges: readonly GraphEdgeDto[],
): UserGraphSummary {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const userIds = new Set(nodes.filter((n) => n.type === 'USER').map((n) => n.id));

  const sessionOwner = new Map<string, string>();
  const childrenIdsByUser = new Map<string, Set<string>>();
  const monitorCountByUser = new Map<string, number>();
  const edgeSumByUser = new Map<string, number>();

  for (const uid of userIds) {
    childrenIdsByUser.set(uid, new Set());
  }

  // First pass: map sessions to their owning users via HAS_SESSION or session meta
  for (const node of nodes) {
    if (node.type === 'SESSION') {
      const metaUid = typeof node.meta?.['user_id'] === 'string' ? node.meta['user_id'] : null;
      if (metaUid && userIds.has(metaUid)) {
        sessionOwner.set(node.id, metaUid);
        childrenIdsByUser.get(metaUid)?.add(node.id);
      }
    }
  }

  for (const edge of edges) {
    const { src, dst } = getEdgeEndpoints(edge);
    if (edge.relation === 'HAS_SESSION' && userIds.has(src)) {
      sessionOwner.set(dst, src);
      childrenIdsByUser.get(src)?.add(dst);
    }
  }

  // Second pass: resolve direct and session-bridged children + event counts
  for (const edge of edges) {
    const { src, dst } = getEdgeEndpoints(edge);
    if (edge.relation === 'MONITORS' && userIds.has(dst)) {
      monitorCountByUser.set(dst, Math.max(monitorCountByUser.get(dst) ?? 0, edge.count));
      continue;
    }

    if (userIds.has(src)) {
      childrenIdsByUser.get(src)?.add(dst);
      edgeSumByUser.set(src, (edgeSumByUser.get(src) ?? 0) + edge.count);
    } else if (sessionOwner.has(src)) {
      const uid = sessionOwner.get(src);
      if (uid) {
        childrenIdsByUser.get(uid)?.add(src);
        childrenIdsByUser.get(uid)?.add(dst);
        edgeSumByUser.set(uid, (edgeSumByUser.get(uid) ?? 0) + edge.count);
      }
    }
  }

  const eventCountByUser = new Map<string, number>();
  const detailsByUser = new Map<string, UserActivityDetails>();

  for (const uid of userIds) {
    const mon = monitorCountByUser.get(uid) ?? 0;
    const sum = edgeSumByUser.get(uid) ?? 0;
    eventCountByUser.set(uid, mon > 0 ? mon : sum);

    const detail: UserActivityDetails = {
      sessions: [],
      devices: [],
      ips: [],
      resources: [],
    };
    for (const childId of childrenIdsByUser.get(uid) ?? []) {
      const child = nodeMap.get(childId);
      if (!child) continue;
      if (child.type === 'SESSION') detail.sessions.push(child);
      else if (child.type === 'DEVICE') detail.devices.push(child);
      else if (child.type === 'IP') detail.ips.push(child);
      else if (child.type === 'RESOURCE') detail.resources.push(child);
    }
    detail.sessions.sort((a, b) => a.label.localeCompare(b.label));
    detail.devices.sort((a, b) => a.label.localeCompare(b.label));
    detail.ips.sort((a, b) => a.label.localeCompare(b.label));
    detail.resources.sort((a, b) => a.label.localeCompare(b.label));
    detailsByUser.set(uid, detail);
  }

  return { eventCountByUser, detailsByUser };
}

interface ChildCardItem {
  key: string;
  dots: string[];
  title: string;
  subtitle: string;
}

function buildExpandedCards(detail: UserActivityDetails): ChildCardItem[] {
  const cards: ChildCardItem[] = [];
  if (detail.sessions.length > 0) {
    const primary = detail.sessions[0]?.label ?? '';
    cards.push({
      key: 'sessions',
      dots: ['#0284c7'],
      title: primary,
      subtitle:
        detail.sessions.length > 1
          ? `Active Session (+${String(detail.sessions.length - 1)})`
          : 'Active Session',
    });
  }

  if (detail.devices.length > 0 || detail.ips.length > 0) {
    const devLabel = detail.devices[0]?.label;
    const ipLabel = detail.ips[0]?.label;
    const parts = [devLabel, ipLabel].filter((p): p is string => Boolean(p));
    const dots: string[] = [];
    if (devLabel) dots.push('#6366f1');
    if (ipLabel) dots.push('#64748b');
    const extraDevices = detail.devices.length > 1 ? detail.devices.length - 1 : 0;
    const extraIps = detail.ips.length > 1 ? detail.ips.length - 1 : 0;
    const extras: string[] = [];
    if (extraDevices > 0) extras.push(`+${String(extraDevices)} dev`);
    if (extraIps > 0) extras.push(`+${String(extraIps)} loc`);

    cards.push({
      key: 'device-ip',
      dots,
      title: parts.join(' · '),
      subtitle:
        extras.length > 0
          ? `Device & Source Location (${extras.join(', ')})`
          : 'Device & Source Location',
    });
  }

  if (detail.resources.length > 0) {
    cards.push({
      key: 'resources',
      dots: ['#8b5cf6'],
      title: formatResourceSummary(detail.resources),
      subtitle:
        detail.resources.length === 1
          ? '1 Resource Accessed'
          : `${String(detail.resources.length)} Protected Pages Accessed`,
    });
  }

  return cards;
}

export function GraphCanvas({ nodes, edges, darkMode, onSelectNode }: GraphCanvasProps) {
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const [viewportWidth, setViewportWidth] = useState(1100);
  const [zoomMultiplier, setZoomMultiplier] = useState(1);
  const [expandedUserIds, setExpandedUserIds] = useState<Set<string>>(() => new Set());
  const [dropdownUserId, setDropdownUserId] = useState<string | null>(null);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const updateWidth = () => {
      if (el.clientWidth > 0) {
        setViewportWidth(el.clientWidth);
      }
    };
    updateWidth();
    const observer = new ResizeObserver(updateWidth);
    observer.observe(el);
    return () => {
      observer.disconnect();
    };
  }, []);

  const serverNode = useMemo(() => nodes.find((n) => n.type === 'SERVER') ?? null, [nodes]);

  const userNodes = useMemo(
    () =>
      [...nodes.filter((n) => n.type === 'USER')].sort((a, b) => {
        const riskDiff = (b.risk ?? 0) - (a.risk ?? 0);
        return riskDiff !== 0 ? riskDiff : a.label.localeCompare(b.label);
      }),
    [nodes],
  );

  const flaggedUsers = useMemo(
    () =>
      userNodes.filter((u) => {
        const st = statusFromRiskScore(u.risk, u.status);
        return st === 'CRITICAL' || st === 'SUSPICIOUS';
      }),
    [userNodes],
  );

  const { eventCountByUser, detailsByUser } = useMemo(
    () => buildUserGraphSummary(nodes, edges),
    [nodes, edges],
  );

  const toggleUserBranch = (uid: string) => {
    setExpandedUserIds((prev) => {
      const next = new Set(prev);
      if (next.has(uid)) {
        next.delete(uid);
      } else {
        next.add(uid);
      }
      return next;
    });
    setDropdownUserId((prev) => (prev === uid ? null : uid));
  };

  // Logical coordinate system sized generously so users and expanded columns never overlap
  const colSpacing = 175;
  const logicalWidth = Math.max(960, userNodes.length * colSpacing + 120);
  const rootX = logicalWidth / 2;
  const rootEdgeStartY = serverNode ? 124 : 36;
  const userTopY = serverNode ? 194 : 64;

  const userPositions = useMemo(() => {
    const count = userNodes.length;
    if (count === 0) return [];
    const usableSpan = Math.min(logicalWidth - 180, Math.max(220, (count - 1) * colSpacing));
    const startX = count === 1 ? rootX : rootX - usableSpan / 2;
    const step = count <= 1 ? 0 : usableSpan / (count - 1);
    return userNodes.map((user, idx) => ({
      user,
      x: startX + idx * step,
    }));
  }, [userNodes, logicalWidth, rootX]);

  const anyExpandedWithCards = userNodes.some(
    (u) =>
      expandedUserIds.has(u.id) &&
      buildExpandedCards(
        detailsByUser.get(u.id) ?? { sessions: [], devices: [], ips: [], resources: [] },
      ).length > 0,
  );
  const logicalHeight = anyExpandedWithCards || dropdownUserId ? 610 : 520;

  const fitScale = viewportWidth > 0 ? Math.min(1, viewportWidth / logicalWidth) : 1;
  const effectiveScale = fitScale * zoomMultiplier;

  const activeDropdownPos = userPositions.find((p) => p.user.id === dropdownUserId) ?? null;
  const activeDropdownUser = activeDropdownPos?.user ?? null;
  const activeDropdownDetails = activeDropdownUser
    ? detailsByUser.get(activeDropdownUser.id)
    : undefined;

  const dropdownLeft = activeDropdownPos
    ? Math.max(
        24,
        Math.min(
          logicalWidth - 494,
          activeDropdownPos.x < logicalWidth / 2
            ? activeDropdownPos.x + 125
            : activeDropdownPos.x - 585,
        ),
      )
    : 24;

  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
        <div className="flex flex-wrap items-baseline gap-2.5">
          <span className="text-sm font-bold text-slate-900 dark:text-slate-100">
            Temporal Activity Graph
          </span>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {userNodes.length} {userNodes.length === 1 ? 'user' : 'users'}
          </span>
          {flaggedUsers.length > 0 && (
            <span className="text-xs font-semibold text-red-600 dark:text-red-400">
              · {flaggedUsers.length} suspicious
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 text-xs">
          <button
            type="button"
            onClick={() => {
              setZoomMultiplier(1);
              if (viewportRef.current) {
                viewportRef.current.scrollLeft = 0;
              }
            }}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Maximize2 className="h-3 w-3" />
            Fit
          </button>
          <button
            type="button"
            onClick={() => {
              setExpandedUserIds(new Set());
              setDropdownUserId(null);
            }}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Minimize2 className="h-3 w-3" />
            Collapse All
          </button>
          <button
            type="button"
            onClick={() => {
              setExpandedUserIds(new Set(userNodes.map((u) => u.id)));
            }}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            Expand All
          </button>
        </div>
      </div>

      {/* Spacious Interactive Tree Viewport */}
      <div
        ref={viewportRef}
        data-testid="cytoscape-canvas"
        onWheel={(e) => {
          if (e.ctrlKey) {
            e.preventDefault();
            setZoomMultiplier((prev) =>
              Math.min(1.6, Math.max(0.75, prev + (e.deltaY < 0 ? 0.08 : -0.08))),
            );
          }
        }}
        className="relative w-full overflow-x-auto bg-white dark:bg-slate-900"
        style={{ minHeight: `${String(Math.round(logicalHeight * effectiveScale))}px` }}
      >
        {nodes.length === 0 ? (
          <div className="flex h-[480px] items-center justify-center text-xs text-slate-500 dark:text-slate-400">
            No graph nodes match the current filter or replay timestamp.
          </div>
        ) : (
          <div
            className="mx-auto"
            style={{
              width: `${String(Math.round(logicalWidth * effectiveScale))}px`,
              height: `${String(Math.round(logicalHeight * effectiveScale))}px`,
            }}
          >
            <div
              className="relative select-none"
              style={{
                width: `${String(logicalWidth)}px`,
                height: `${String(logicalHeight)}px`,
                transform: `scale(${String(effectiveScale)})`,
                transformOrigin: 'top left',
              }}
            >
              {/* SVG Curved Connector Layer */}
              <svg
                className="pointer-events-none absolute inset-0 h-full w-full"
                viewBox={`0 0 ${String(logicalWidth)} ${String(logicalHeight)}`}
              >
                {serverNode &&
                  userPositions.map(({ user, x }) => {
                    const st = statusFromRiskScore(user.risk, user.status);
                    const strokeColor =
                      st === 'CRITICAL'
                        ? '#ef4444'
                        : st === 'SUSPICIOUS'
                          ? '#f59e0b'
                          : darkMode
                            ? '#475569'
                            : '#cbd5e1';
                    const strokeWidth = st === 'CRITICAL' ? 2.6 : st === 'SUSPICIOUS' ? 2.2 : 1.6;
                    const pathD = `M ${String(rootX)} ${String(rootEdgeStartY)} C ${String(rootX)} ${String(rootEdgeStartY + 42)}, ${String(x)} ${String(userTopY - 46)}, ${String(x)} ${String(userTopY)}`;
                    return (
                      <path
                        key={`srv-${user.id}`}
                        d={pathD}
                        fill="none"
                        stroke={strokeColor}
                        strokeWidth={strokeWidth}
                        strokeLinecap="round"
                      />
                    );
                  })}

                {userPositions.map(({ user, x }) => {
                  if (!expandedUserIds.has(user.id)) return null;
                  const detail = detailsByUser.get(user.id);
                  if (!detail) return null;
                  const cards = buildExpandedCards(detail);
                  if (cards.length === 0) return null;

                  const st = statusFromRiskScore(user.risk, user.status);
                  const strokeColor =
                    st === 'CRITICAL'
                      ? '#ef4444'
                      : st === 'SUSPICIOUS'
                        ? '#f59e0b'
                        : darkMode
                          ? '#475569'
                          : '#cbd5e1';
                  const strokeWidth = st === 'ACTIVE' ? 1.6 : 2.2;
                  const pillBottomY = userTopY + 102;
                  const lastCardTopY = 360 + (cards.length - 1) * 92;

                  return (
                    <line
                      key={`branch-${user.id}`}
                      x1={x}
                      y1={pillBottomY}
                      x2={x}
                      y2={lastCardTopY}
                      stroke={strokeColor}
                      strokeWidth={strokeWidth}
                      strokeLinecap="round"
                    />
                  );
                })}
              </svg>

              {/* Root SERVER Node */}
              {serverNode && (
                <div
                  className="absolute flex -translate-x-1/2 flex-col items-center"
                  style={{ left: `${String(rootX)}px`, top: '30px' }}
                >
                  <div className="relative flex h-16 w-16 items-center justify-center rounded-full border-2 border-slate-300 bg-white dark:border-slate-600 dark:bg-slate-900">
                    <div className="flex h-[52px] w-[52px] items-center justify-center rounded-full bg-slate-900 text-xs font-bold tracking-wider text-white dark:bg-slate-950">
                      SRV
                    </div>
                    {flaggedUsers.length > 0 && (
                      <span className="absolute -top-0.5 -right-0.5 flex h-5 w-5 items-center justify-center rounded-full border-2 border-white bg-red-600 text-[10px] font-bold text-white dark:border-slate-900">
                        {flaggedUsers.length}
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 text-[11px] font-bold tracking-wider text-slate-700 uppercase dark:text-slate-300">
                    {serverNode.label}
                  </div>
                </div>
              )}

              {/* User Row Nodes */}
              {userPositions.map(({ user, x }) => {
                const st = statusFromRiskScore(user.risk, user.status);
                const evCount = eventCountByUser.get(user.id) ?? 0;
                const isExpanded = expandedUserIds.has(user.id);
                const isCritical = st === 'CRITICAL';
                const isSuspicious = st === 'SUSPICIOUS';

                const circleClasses = isCritical
                  ? 'border-[2.5px] border-red-600 text-red-600 shadow-[0_0_0_4px_rgba(220,38,38,0.08)] dark:text-red-400'
                  : isSuspicious
                    ? 'border-[2.5px] border-amber-500 text-amber-600 shadow-[0_0_0_4px_rgba(245,158,11,0.10)] dark:text-amber-400'
                    : 'border-[1.75px] border-slate-400 text-slate-700 dark:border-slate-600 dark:text-slate-200';

                const labelColor = isCritical
                  ? 'text-red-600 dark:text-red-400'
                  : isSuspicious
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-slate-700 dark:text-slate-300';

                const pillClasses = isCritical
                  ? 'border-red-200 bg-red-50 text-red-700 hover:bg-red-100 dark:border-red-900 dark:bg-red-950/70 dark:text-red-300'
                  : isSuspicious
                    ? 'border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100 dark:border-amber-900 dark:bg-amber-950/70 dark:text-amber-300'
                    : 'border-slate-300 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300';

                return (
                  <div
                    key={user.id}
                    className="absolute flex -translate-x-1/2 flex-col items-center"
                    style={{ left: `${String(x)}px`, top: `${String(userTopY)}px` }}
                  >
                    <button
                      type="button"
                      aria-label={`Inspect user ${user.label}`}
                      onClick={() => {
                        toggleUserBranch(user.id);
                      }}
                      className={`relative flex h-12 w-12 items-center justify-center rounded-full bg-white text-xs font-bold transition hover:scale-105 dark:bg-slate-900 ${circleClasses}`}
                    >
                      {getUserInitials(user.label)}
                      {st !== 'ACTIVE' && (
                        <span
                          className={`absolute -top-1 -right-1 flex h-5 w-5 items-center justify-center rounded-full border-2 border-white text-[10px] font-bold text-white dark:border-slate-900 ${
                            isCritical ? 'bg-red-600' : 'bg-amber-500'
                          }`}
                        >
                          !
                        </span>
                      )}
                    </button>

                    <span
                      className={`mt-1.5 max-w-[140px] truncate text-xs font-semibold ${labelColor}`}
                    >
                      {user.label}
                    </span>

                    <button
                      type="button"
                      onClick={() => {
                        toggleUserBranch(user.id);
                      }}
                      className={`mt-1 inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-semibold transition ${pillClasses}`}
                    >
                      <span>
                        {evCount} {evCount === 1 ? 'evt' : 'evts'}
                      </span>
                      {isExpanded ? (
                        <ChevronUp className="h-3 w-3" />
                      ) : (
                        <ChevronDown className="h-3 w-3" />
                      )}
                    </button>
                  </div>
                );
              })}

              {/* Expanded Grouped Sub-Node Cards Under Expanded Users */}
              {userPositions.map(({ user, x }) => {
                if (!expandedUserIds.has(user.id)) return null;
                const detail = detailsByUser.get(user.id);
                if (!detail) return null;
                const cards = buildExpandedCards(detail);
                if (cards.length === 0) return null;

                const st = statusFromRiskScore(user.risk, user.status);
                const cardBorder =
                  st === 'CRITICAL'
                    ? 'border-red-400 shadow-[0_2px_10px_rgba(239,68,68,0.10)] dark:border-red-700'
                    : st === 'SUSPICIOUS'
                      ? 'border-amber-400 shadow-[0_2px_10px_rgba(245,158,11,0.10)] dark:border-amber-700'
                      : 'border-slate-300 shadow-sm dark:border-slate-700';

                return cards.map((card, idx) => (
                  <button
                    key={`${user.id}-${card.key}`}
                    type="button"
                    onClick={() => {
                      setDropdownUserId(user.id);
                    }}
                    className="absolute flex -translate-x-1/2 flex-col items-center text-center"
                    style={{ left: `${String(x)}px`, top: `${String(360 + idx * 92)}px` }}
                  >
                    <div
                      className={`inline-flex max-w-[230px] items-center gap-1.5 rounded-xl border-[1.5px] bg-white px-3 py-1.5 text-[11px] font-semibold text-slate-800 transition hover:brightness-95 dark:bg-slate-900 dark:text-slate-200 ${cardBorder}`}
                    >
                      {card.dots.map((dotColor, dIdx) => (
                        <span
                          key={dIdx}
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ backgroundColor: dotColor }}
                        />
                      ))}
                      <span className="truncate">{card.title}</span>
                    </div>
                    <span className="mt-1 text-[10px] text-slate-500 dark:text-slate-400">
                      {card.subtitle}
                    </span>
                  </button>
                ));
              })}

              {/* Floating Activity Dropdown Menu for Selected User */}
              {activeDropdownUser && activeDropdownDetails && (
                <div
                  data-testid="user-activity-dropdown"
                  className="absolute z-20 w-[470px] rounded-xl border border-slate-300 bg-white p-4 text-xs shadow-xl dark:border-slate-700 dark:bg-slate-900"
                  style={{ left: `${String(dropdownLeft)}px`, top: '348px' }}
                >
                  <div className="mb-3 flex items-center justify-between gap-2 border-b border-slate-100 pb-2.5 dark:border-slate-800">
                    <div className="flex items-center gap-2">
                      {statusFromRiskScore(activeDropdownUser.risk, activeDropdownUser.status) !==
                        'ACTIVE' && (
                        <ShieldAlert className="h-4 w-4 text-red-600 dark:text-red-400" />
                      )}
                      <span className="font-mono text-sm font-bold text-slate-900 dark:text-slate-100">
                        {activeDropdownUser.label}
                      </span>
                      <span
                        className="rounded-full px-2 py-0.5 text-[10px] font-bold text-white"
                        style={{ backgroundColor: getNodeVisualSpec(activeDropdownUser).color }}
                      >
                        {activeDropdownUser.risk ?? 0} · {activeDropdownUser.status ?? 'ACTIVE'}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          onSelectNode(activeDropdownUser);
                        }}
                        className="rounded-lg bg-teal-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-teal-700"
                      >
                        Investigate Activity
                      </button>
                      <button
                        type="button"
                        aria-label="Close activity dropdown"
                        onClick={() => {
                          setDropdownUserId(null);
                        }}
                        className="rounded-md p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-x-4 gap-y-3">
                    <div>
                      <div className="mb-1 text-[10px] font-bold tracking-wider text-slate-500 uppercase dark:text-slate-400">
                        Sessions ({activeDropdownDetails.sessions.length})
                      </div>
                      <div className="max-h-20 space-y-0.5 overflow-y-auto font-mono text-[11px] text-slate-800 dark:text-slate-200">
                        {activeDropdownDetails.sessions.map((s) => (
                          <div key={s.id} className="truncate">
                            {s.label}
                          </div>
                        ))}
                        {activeDropdownDetails.sessions.length === 0 && (
                          <div className="text-slate-400">None</div>
                        )}
                      </div>
                    </div>

                    <div>
                      <div className="mb-1 text-[10px] font-bold tracking-wider text-slate-500 uppercase dark:text-slate-400">
                        Locations &amp; Devices
                      </div>
                      <div className="max-h-20 space-y-0.5 overflow-y-auto text-[11px] text-slate-800 dark:text-slate-200">
                        {activeDropdownDetails.devices.map((d) => (
                          <div key={d.id} className="truncate">
                            {d.label}
                          </div>
                        ))}
                        {activeDropdownDetails.ips.length > 0 && (
                          <div className="truncate font-mono">
                            {activeDropdownDetails.ips.map((ip) => ip.label).join(' · ')}
                          </div>
                        )}
                        {activeDropdownDetails.devices.length === 0 &&
                          activeDropdownDetails.ips.length === 0 && (
                            <div className="text-slate-400">None</div>
                          )}
                      </div>
                    </div>

                    <div className="col-span-2">
                      <div className="mb-1 text-[10px] font-bold tracking-wider text-slate-500 uppercase dark:text-slate-400">
                        Accessed Resources ({activeDropdownDetails.resources.length})
                      </div>
                      {activeDropdownDetails.resources.length === 0 ? (
                        <div className="text-[11px] text-slate-400">None</div>
                      ) : (
                        <div className="max-h-16 overflow-y-auto font-mono text-[11px] text-slate-800 dark:text-slate-200">
                          {activeDropdownDetails.resources
                            .slice(0, 4)
                            .map((r) => r.label)
                            .join(', ')}
                          {activeDropdownDetails.resources.length > 4 && (
                            <span className="ml-1.5 font-sans font-semibold text-red-600 dark:text-red-400">
                              +{activeDropdownDetails.resources.length - 4} more resources
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
