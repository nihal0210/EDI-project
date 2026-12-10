import { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import { ChevronDown, ChevronRight, Maximize2, Minimize2, ShieldAlert } from 'lucide-react';
import type { GraphEdgeDto, GraphNodeDto } from '../lib/api.js';
import { getNodeVisualSpec, statusFromRiskScore } from '../lib/graphStyles.js';

export interface GraphCanvasProps {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  darkMode: boolean;
  onSelectNode: (node: GraphNodeDto) => void;
}

interface PositionedNode {
  node: GraphNodeDto;
  x: number;
  y: number;
  displayLabel: string;
}

function buildUserActivitySummary(nodes: readonly GraphNodeDto[], edges: readonly GraphEdgeDto[]) {
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const userIds = new Set(nodes.filter((n) => n.type === 'USER').map((n) => n.id));

  // Map every session to its owning user via HAS_SESSION
  const sessionOwner = new Map<string, string>();
  for (const e of edges) {
    if (e.relation === 'HAS_SESSION' && userIds.has(e.src)) {
      sessionOwner.set(e.dst, e.src);
    }
  }

  // Group child entity IDs and edge event counts per user
  const childrenByUser = new Map<string, Set<string>>();
  const eventCountByUser = new Map<string, number>();
  const edgeOwner = new Map<string, string>();

  for (const uid of userIds) {
    childrenByUser.set(uid, new Set());
    eventCountByUser.set(uid, 0);
  }

  for (const e of edges) {
    let ownerUid: string | undefined;
    if (e.relation === 'MONITORS' && userIds.has(e.dst)) {
      ownerUid = e.dst;
    } else if (userIds.has(e.src)) {
      ownerUid = e.src;
      childrenByUser.get(ownerUid)?.add(e.dst);
    } else if (sessionOwner.has(e.src)) {
      ownerUid = sessionOwner.get(e.src);
      if (ownerUid) {
        childrenByUser.get(ownerUid)?.add(e.src);
        childrenByUser.get(ownerUid)?.add(e.dst);
      }
    }

    if (ownerUid) {
      edgeOwner.set(e.id, ownerUid);
      if (e.relation !== 'MONITORS') {
        eventCountByUser.set(ownerUid, (eventCountByUser.get(ownerUid) ?? 0) + e.count);
      }
    }
  }

  // Fallback for MONITORS-only counts if no child edges exist yet
  for (const e of edges) {
    if (e.relation === 'MONITORS' && userIds.has(e.dst)) {
      const current = eventCountByUser.get(e.dst) ?? 0;
      if (current === 0) {
        eventCountByUser.set(e.dst, e.count);
      }
    }
  }

  const childDetailsByUser = new Map<
    string,
    {
      sessions: GraphNodeDto[];
      devices: GraphNodeDto[];
      ips: GraphNodeDto[];
      resources: GraphNodeDto[];
    }
  >();

  for (const [uid, childIds] of childrenByUser.entries()) {
    const detail = {
      sessions: [] as GraphNodeDto[],
      devices: [] as GraphNodeDto[],
      ips: [] as GraphNodeDto[],
      resources: [] as GraphNodeDto[],
    };
    for (const cid of childIds) {
      const child = nodeMap.get(cid);
      if (!child) continue;
      if (child.type === 'SESSION') detail.sessions.push(child);
      else if (child.type === 'DEVICE') detail.devices.push(child);
      else if (child.type === 'IP') detail.ips.push(child);
      else if (child.type === 'RESOURCE') detail.resources.push(child);
    }
    childDetailsByUser.set(uid, detail);
  }

  return { childrenByUser, eventCountByUser, edgeOwner, childDetailsByUser };
}

function computeTreePositions(
  nodes: readonly GraphNodeDto[],
  expandedUserIds: ReadonlySet<string>,
  eventCountByUser: ReadonlyMap<string, number>,
  childrenByUser: ReadonlyMap<string, ReadonlySet<string>>,
): {
  positioned: PositionedNode[];
  visibleNodeIds: Set<string>;
} {
  const servers = nodes.filter((n) => n.type === 'SERVER');
  const users = [...nodes.filter((n) => n.type === 'USER')].sort((a, b) => {
    const riskDiff = (b.risk ?? 0) - (a.risk ?? 0);
    return riskDiff !== 0 ? riskDiff : a.label.localeCompare(b.label);
  });
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));

  const visibleNodeIds = new Set<string>();
  for (const s of servers) visibleNodeIds.add(s.id);
  for (const u of users) visibleNodeIds.add(u.id);

  // Include children for expanded users, or orphan nodes when no users exist
  const assignedChildren = new Set<string>();
  for (const u of users) {
    const kids = childrenByUser.get(u.id);
    if (!kids) continue;
    for (const kid of kids) assignedChildren.add(kid);
    if (expandedUserIds.has(u.id)) {
      for (const kid of kids) visibleNodeIds.add(kid);
    }
  }
  if (users.length === 0) {
    for (const n of nodes) visibleNodeIds.add(n.id);
  } else {
    for (const n of nodes) {
      if (n.type !== 'SERVER' && n.type !== 'USER' && !assignedChildren.has(n.id)) {
        visibleNodeIds.add(n.id);
      }
    }
  }

  const positioned: PositionedNode[] = [];
  const placedIds = new Set<string>();

  // Calculate horizontal width slot needed per user branch
  const userSlots = users.map((u) => {
    const expanded = expandedUserIds.has(u.id);
    if (!expanded) {
      return {
        user: u,
        width: 220,
        contextNodes: [] as GraphNodeDto[],
        resourceNodes: [] as GraphNodeDto[],
      };
    }
    const kids = [...(childrenByUser.get(u.id) ?? [])]
      .map((id) => nodeMap.get(id))
      .filter((n): n is GraphNodeDto => Boolean(n));
    const contextNodes = kids.filter(
      (n) => n.type === 'DEVICE' || n.type === 'IP' || n.type === 'SESSION',
    );
    const resourceNodes = kids.filter((n) => n.type === 'RESOURCE');
    const ctxCols = Math.min(4, Math.max(1, contextNodes.length));
    const resCols = Math.min(4, Math.max(1, resourceNodes.length));
    const maxCols = Math.max(ctxCols, resCols);
    return {
      user: u,
      width: Math.max(260, maxCols * 155 + 40),
      contextNodes,
      resourceNodes,
    };
  });

  const totalWidth = Math.max(
    860,
    userSlots.reduce((sum, s) => sum + s.width, 0),
  );
  const startX = (totalWidth - userSlots.reduce((sum, s) => sum + s.width, 0)) / 2;

  // Tier 0: Server(s)
  servers.forEach((srv, idx) => {
    const offset = (idx - (servers.length - 1) / 2) * 220;
    positioned.push({
      node: srv,
      x: totalWidth / 2 + offset,
      y: 70,
      displayLabel: srv.label,
    });
    placedIds.add(srv.id);
  });

  // Tier 1 + Expanded Subtrees: Users & their children
  let cursorX = startX;
  for (const slot of userSlots) {
    const centerX = cursorX + slot.width / 2;
    cursorX += slot.width;

    const evCount = eventCountByUser.get(slot.user.id) ?? 0;
    const expanded = expandedUserIds.has(slot.user.id);
    const arrow = expanded ? '▲' : '▼';
    const evWord = evCount === 1 ? 'evt' : 'evts';
    const userLabel =
      evCount > 0 ? `${slot.user.label}\n${String(evCount)} ${evWord} ${arrow}` : slot.user.label;

    positioned.push({
      node: slot.user,
      x: centerX,
      y: servers.length > 0 ? 235 : 90,
      displayLabel: userLabel,
    });
    placedIds.add(slot.user.id);

    if (!expanded) continue;

    const baseTierY = (servers.length > 0 ? 235 : 90) + 145;
    const ctxCols = 4;
    slot.contextNodes.forEach((child, idx) => {
      if (placedIds.has(child.id)) return;
      const row = Math.floor(idx / ctxCols);
      const col = idx % ctxCols;
      const colsInRow = Math.min(ctxCols, slot.contextNodes.length - row * ctxCols);
      const x = centerX + (col - (colsInRow - 1) / 2) * 150;
      const y = baseTierY + row * 95;
      positioned.push({
        node: child,
        x,
        y,
        displayLabel: child.label.length > 22 ? `${child.label.slice(0, 20)}…` : child.label,
      });
      placedIds.add(child.id);
    });

    const ctxRows = Math.ceil(slot.contextNodes.length / ctxCols);
    const resBaseY = baseTierY + Math.max(1, ctxRows) * 105 + 25;
    const resCols = 4;
    slot.resourceNodes.forEach((child, idx) => {
      if (placedIds.has(child.id)) return;
      const row = Math.floor(idx / resCols);
      const col = idx % resCols;
      const colsInRow = Math.min(resCols, slot.resourceNodes.length - row * resCols);
      const x = centerX + (col - (colsInRow - 1) / 2) * 150;
      const y = resBaseY + row * 85;
      positioned.push({
        node: child,
        x,
        y,
        displayLabel: child.label.length > 22 ? `${child.label.slice(0, 20)}…` : child.label,
      });
      placedIds.add(child.id);
    });
  }

  // Any remaining visible unplaced nodes (e.g. when filtering out USER nodes)
  const remaining = nodes.filter((n) => visibleNodeIds.has(n.id) && !placedIds.has(n.id));
  remaining.forEach((n, idx) => {
    const col = idx % 5;
    const row = Math.floor(idx / 5);
    positioned.push({
      node: n,
      x: 150 + col * 170,
      y: 120 + row * 110,
      displayLabel: n.label,
    });
    placedIds.add(n.id);
  });

  return { positioned, visibleNodeIds };
}

export function GraphCanvas({ nodes, edges, darkMode, onSelectNode }: GraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const onSelectRef = useRef(onSelectNode);
  onSelectRef.current = onSelectNode;

  const [expandedUserIds, setExpandedUserIds] = useState<Set<string>>(() => new Set());
  const [dropdownUserId, setDropdownUserId] = useState<string | null>(null);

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

  const { childrenByUser, eventCountByUser, edgeOwner, childDetailsByUser } = useMemo(
    () => buildUserActivitySummary(nodes, edges),
    [nodes, edges],
  );

  const toggleUserExpanded = (uid: string) => {
    setExpandedUserIds((prev) => {
      const next = new Set(prev);
      if (next.has(uid)) {
        next.delete(uid);
      } else {
        next.add(uid);
      }
      return next;
    });
  };

  const toggleUserRef = useRef(toggleUserExpanded);
  toggleUserRef.current = toggleUserExpanded;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const cy = cytoscape({
      container,
      elements: [],
      minZoom: 0.25,
      maxZoom: 2.2,
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(fillColor)',
            shape: 'ellipse',
            width: 'data(size)',
            height: 'data(size)',
            label: 'data(displayLabel)',
            color: darkMode ? '#e2e8f0' : '#0f172a',
            'font-size': 12,
            'font-weight': 600,
            'text-wrap': 'wrap',
            'text-max-width': '135px',
            'text-valign': 'bottom',
            'text-margin-y': 8,
            'border-width': 'data(borderWidth)',
            'border-color': 'data(borderColor)',
          },
        },
        {
          selector: 'node[entityType="SERVER"]',
          style: {
            shape: 'ellipse',
            'background-color': '#0f172a',
            'border-width': 3,
            'border-color': '#cbd5e1',
            'font-size': 12,
            'font-weight': 700,
          },
        },
        {
          selector: 'node[entityType="USER"]',
          style: {
            'text-valign': 'bottom',
            'text-margin-y': 8,
          },
        },
        { selector: 'node[entityType="DEVICE"]', style: { shape: 'round-rectangle' } },
        { selector: 'node[entityType="IP"]', style: { shape: 'diamond' } },
        { selector: 'node[entityType="RESOURCE"]', style: { shape: 'rectangle' } },
        {
          selector: 'edge',
          style: {
            width: 'data(edgeWidth)',
            'line-color': 'data(edgeColor)',
            'target-arrow-color': 'data(edgeColor)',
            'target-arrow-shape': 'none',
            'curve-style': 'unbundled-bezier',
            'control-point-distances': [28, -28],
            'control-point-weights': [0.25, 0.75],
            opacity: 0.9,
          },
        },
        {
          selector: 'edge[highlighted="yes"]',
          style: {
            'z-index': 20,
            opacity: 1,
          },
        },
      ],
      layout: { name: 'preset' },
    });

    cy.on('tap', 'node', (evt) => {
      const target = evt.target as cytoscape.NodeSingular;
      const raw = target.data('rawNode') as GraphNodeDto | undefined;
      if (!raw) return;
      if (raw.type === 'USER') {
        toggleUserRef.current(raw.id);
        setDropdownUserId(raw.id);
      } else {
        onSelectRef.current(raw);
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, []);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.style()
      .selector('node')
      .style({
        color: darkMode ? '#e2e8f0' : '#0f172a',
      })
      .update();
  }, [darkMode]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    const { positioned, visibleNodeIds } = computeTreePositions(
      nodes,
      expandedUserIds,
      eventCountByUser,
      childrenByUser,
    );

    const userStatusMap = new Map(
      userNodes.map((u) => [u.id, statusFromRiskScore(u.risk, u.status)]),
    );

    const elements: ElementDefinition[] = [
      ...positioned.map(({ node, x, y, displayLabel }) => {
        const visual = getNodeVisualSpec(node);
        const isUser = node.type === 'USER';
        const userStatus = isUser ? statusFromRiskScore(node.risk, node.status) : null;
        const fillColor =
          node.type === 'SERVER'
            ? '#0f172a'
            : isUser
              ? darkMode
                ? '#0f172a'
                : '#ffffff'
              : visual.color;
        const borderColor =
          node.type === 'SERVER'
            ? flaggedUsers.length > 0
              ? '#ef4444'
              : '#94a3b8'
            : isUser
              ? userStatus === 'CRITICAL'
                ? '#dc2626'
                : userStatus === 'SUSPICIOUS'
                  ? '#f59e0b'
                  : '#94a3b8'
              : darkMode
                ? '#0f172a'
                : '#ffffff';
        const borderWidth = isUser && userStatus !== 'ACTIVE' ? 3 : isUser ? 2 : 2;

        return {
          data: {
            id: node.id,
            displayLabel,
            entityType: node.type,
            fillColor,
            borderColor,
            borderWidth,
            size: node.type === 'SERVER' ? 54 : node.type === 'USER' ? 46 : visual.size,
            rawNode: node,
          },
          position: { x, y },
        };
      }),
      ...edges
        .filter((e) => visibleNodeIds.has(e.src) && visibleNodeIds.has(e.dst))
        .map((edge) => {
          const ownerUid = edgeOwner.get(edge.id);
          const ownerStatus = ownerUid ? userStatusMap.get(ownerUid) : undefined;
          const isCritical = ownerStatus === 'CRITICAL';
          const isSuspicious = ownerStatus === 'SUSPICIOUS';
          const edgeColor = isCritical
            ? '#ef4444'
            : isSuspicious
              ? '#f59e0b'
              : darkMode
                ? '#334155'
                : '#cbd5e1';

          return {
            data: {
              id: edge.id,
              source: edge.src,
              target: edge.dst,
              relation: edge.relation,
              edgeColor,
              edgeWidth: isCritical ? 2.6 : isSuspicious ? 2.2 : 1.4,
              highlighted: isCritical || isSuspicious ? 'yes' : 'no',
            },
          };
        }),
    ];

    cy.batch(() => {
      cy.elements().remove();
      cy.add(elements);
    });

    if (positioned.length > 0) {
      cy.layout({ name: 'preset', fit: true, padding: 52 }).run();
    }
  }, [
    nodes,
    edges,
    expandedUserIds,
    darkMode,
    userNodes,
    flaggedUsers.length,
    eventCountByUser,
    childrenByUser,
    edgeOwner,
  ]);

  const activeDropdownUser = userNodes.find((u) => u.id === dropdownUserId) ?? null;
  const activeDropdownDetails = activeDropdownUser
    ? childDetailsByUser.get(activeDropdownUser.id)
    : undefined;

  return (
    <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      {/* Tree Graph Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Temporal Activity Graph
          </span>
          <span className="text-slate-500 dark:text-slate-400">
            {userNodes.length} {userNodes.length === 1 ? 'user' : 'users'}
          </span>
          {flaggedUsers.length > 0 && (
            <span className="font-semibold text-red-600 dark:text-red-400">
              · {flaggedUsers.length} suspicious
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 text-xs">
          <button
            type="button"
            onClick={() => {
              cyRef.current?.fit(undefined, 52);
            }}
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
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
            className="inline-flex items-center gap-1 rounded-md border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            <Minimize2 className="h-3 w-3" />
            Collapse All
          </button>
          <button
            type="button"
            onClick={() => {
              setExpandedUserIds(new Set(userNodes.map((u) => u.id)));
            }}
            className="rounded-md border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
          >
            Expand All
          </button>
        </div>
      </div>

      {/* Spacious Cytoscape Tree Canvas */}
      <div className="relative">
        <div
          ref={containerRef}
          data-testid="cytoscape-canvas"
          className="h-[520px] w-full bg-white dark:bg-slate-900"
        />
        {nodes.length === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400">
            No graph nodes match the current filter or replay timestamp.
          </div>
        )}
      </div>

      {/* Interactive User Activity Pills & Expandable Dropdown */}
      {userNodes.length > 0 && (
        <div className="border-t border-slate-200 bg-slate-50/70 px-4 py-3 dark:border-slate-800 dark:bg-slate-950/60">
          <div className="flex flex-wrap items-center gap-2">
            {userNodes.map((u) => {
              const st = statusFromRiskScore(u.risk, u.status);
              const evCount = eventCountByUser.get(u.id) ?? 0;
              const isExpanded = expandedUserIds.has(u.id);
              const isDropdownOpen = dropdownUserId === u.id;
              const pillColor =
                st === 'CRITICAL'
                  ? 'border-red-300 bg-red-50 text-red-700 dark:border-red-900 dark:bg-red-950/70 dark:text-red-300'
                  : st === 'SUSPICIOUS'
                    ? 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-900 dark:bg-amber-950/70 dark:text-amber-300'
                    : 'border-slate-300 bg-white text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300';

              return (
                <button
                  key={u.id}
                  type="button"
                  onClick={() => {
                    toggleUserExpanded(u.id);
                    setDropdownUserId((prev) => (prev === u.id ? null : u.id));
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${pillColor} ${
                    isDropdownOpen ? 'ring-2 ring-teal-500/50' : ''
                  }`}
                >
                  {st !== 'ACTIVE' && <ShieldAlert className="h-3.5 w-3.5 shrink-0" />}
                  <span className="font-mono">{u.label}</span>
                  <span className="rounded bg-black/5 px-1.5 py-0.5 text-[11px] font-semibold dark:bg-white/10">
                    {evCount} {evCount === 1 ? 'evt' : 'evts'}
                  </span>
                  {isExpanded ? (
                    <ChevronDown className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5" />
                  )}
                </button>
              );
            })}
          </div>

          {activeDropdownUser && activeDropdownDetails && (
            <div
              data-testid="user-activity-dropdown"
              className="mt-3 rounded-xl border border-slate-200 bg-white p-3.5 text-xs shadow-sm dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-sm font-semibold">
                    {activeDropdownUser.label}
                  </span>
                  <span
                    className="rounded-full px-2 py-0.5 text-[11px] font-semibold text-white"
                    style={{ backgroundColor: getNodeVisualSpec(activeDropdownUser).color }}
                  >
                    {activeDropdownUser.risk ?? 0} · {activeDropdownUser.status ?? 'ACTIVE'}
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {expandedUserIds.has(activeDropdownUser.id)
                      ? 'Branch expanded in tree'
                      : 'Branch collapsed in tree'}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      onSelectNode(activeDropdownUser);
                    }}
                    className="rounded-lg bg-teal-600 px-3 py-1 font-semibold text-white hover:bg-teal-700"
                  >
                    Investigate Activity
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setDropdownUserId(null);
                    }}
                    className="rounded-lg border border-slate-300 px-2.5 py-1 font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                  >
                    Close
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                <div>
                  <div className="mb-1 font-semibold text-slate-500 dark:text-slate-400">
                    Sessions ({activeDropdownDetails.sessions.length})
                  </div>
                  <div className="max-h-24 space-y-1 overflow-y-auto font-mono text-[11px]">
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
                  <div className="mb-1 font-semibold text-slate-500 dark:text-slate-400">
                    Devices ({activeDropdownDetails.devices.length})
                  </div>
                  <div className="max-h-24 space-y-1 overflow-y-auto text-[11px]">
                    {activeDropdownDetails.devices.map((d) => (
                      <div key={d.id} className="truncate">
                        {d.label}
                      </div>
                    ))}
                    {activeDropdownDetails.devices.length === 0 && (
                      <div className="text-slate-400">None</div>
                    )}
                  </div>
                </div>
                <div>
                  <div className="mb-1 font-semibold text-slate-500 dark:text-slate-400">
                    Locations ({activeDropdownDetails.ips.length})
                  </div>
                  <div className="max-h-24 space-y-1 overflow-y-auto text-[11px]">
                    {activeDropdownDetails.ips.map((ip) => (
                      <div key={ip.id} className="truncate">
                        {ip.label}
                      </div>
                    ))}
                    {activeDropdownDetails.ips.length === 0 && (
                      <div className="text-slate-400">None</div>
                    )}
                  </div>
                </div>
                <div>
                  <div className="mb-1 font-semibold text-slate-500 dark:text-slate-400">
                    Resources ({activeDropdownDetails.resources.length})
                  </div>
                  <div className="max-h-24 space-y-1 overflow-y-auto font-mono text-[11px]">
                    {activeDropdownDetails.resources.map((r) => (
                      <div key={r.id} className="truncate">
                        {r.label}
                      </div>
                    ))}
                    {activeDropdownDetails.resources.length === 0 && (
                      <div className="text-slate-400">None</div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
