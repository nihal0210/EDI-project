import { useEffect, useState } from 'react';
import type { EntityType } from '@watchtower/shared';
import { History, Pause, Play, RefreshCw, Search } from 'lucide-react';
import { GraphCanvas } from '../components/GraphCanvas.js';
import type { GraphNodeDto, GraphResponseDto } from '../lib/api.js';
import { getNodeVisualSpec } from '../lib/graphStyles.js';

const ALL_ENTITY_TYPES: EntityType[] = ['USER', 'SESSION', 'DEVICE', 'IP', 'RESOURCE', 'SERVER'];

export interface GraphExplorerPageProps {
  graph: GraphResponseDto | null;
  darkMode: boolean;
  minRisk: number;
  userFilter: string;
  selectedEntityTypes: EntityType[];
  replayAt: string | null;
  onChangeMinRisk: (minRisk: number) => void;
  onChangeUserFilter: (user: string) => void;
  onToggleEntityType: (type: EntityType) => void;
  onChangeReplayAt: (isoAt: string | null) => void;
  onRefresh: () => void;
  onSelectNode: (node: GraphNodeDto) => void;
  onExpandNode: (nodeId: string) => void;
}

export function GraphExplorerPage({
  graph,
  darkMode,
  minRisk,
  userFilter,
  selectedEntityTypes,
  replayAt,
  onChangeMinRisk,
  onChangeUserFilter,
  onToggleEntityType,
  onChangeReplayAt,
  onRefresh,
  onSelectNode,
  onExpandNode,
}: GraphExplorerPageProps) {
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<1 | 10 | 100>(10);

  const bounds = graph?.timeline_bounds ?? null;
  const minMs = bounds ? new Date(bounds.min_ts).getTime() : 0;
  const maxMs = bounds ? new Date(bounds.max_ts).getTime() : 0;
  const currentMs = replayAt ? new Date(replayAt).getTime() : maxMs;

  useEffect(() => {
    if (!playing || !bounds || maxMs <= minMs) return;
    const stepMs = Math.max(500, Math.round(((maxMs - minMs) / 40) * (speed / 10)));
    const timer = window.setInterval(() => {
      const next = Math.min(maxMs, (replayAt ? new Date(replayAt).getTime() : minMs) + stepMs);
      onChangeReplayAt(new Date(next).toISOString());
      if (next >= maxMs) {
        setPlaying(false);
      }
    }, 350);
    return () => {
      window.clearInterval(timer);
    };
  }, [playing, bounds, minMs, maxMs, speed, replayAt, onChangeReplayAt]);

  const nodes = graph?.nodes ?? [];
  const edges = graph?.edges ?? [];
  const userNodes = nodes.filter((n) => n.type === 'USER');

  return (
    <div className="space-y-4">
      {replayAt && (
        <div
          data-testid="replay-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-2.5 text-xs font-medium text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200"
        >
          <div className="flex items-center gap-2">
            <History className="h-4 w-4" />
            <span>Replay Mode: showing entities and edges at {replayAt}</span>
          </div>
          <button
            type="button"
            onClick={() => {
              setPlaying(false);
              onChangeReplayAt(null);
            }}
            className="rounded-lg bg-amber-600 px-3 py-1 font-semibold text-white hover:bg-amber-700"
          >
            Return to Live
          </button>
        </div>
      )}

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              placeholder="Filter user UID..."
              value={userFilter}
              onChange={(e) => {
                onChangeUserFilter(e.target.value);
              }}
              className="rounded-lg border border-slate-300 bg-white py-1.5 pr-3 pl-8 text-xs dark:border-slate-700 dark:bg-slate-950"
            />
          </div>

          <select
            aria-label="Risk threshold filter"
            value={minRisk}
            onChange={(e) => {
              onChangeMinRisk(Number(e.target.value));
            }}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-950"
          >
            <option value={30}>Flagged Only (Risk &ge; 30)</option>
            <option value={70}>Critical Only (Risk &ge; 70)</option>
            <option value={0}>All Users (Risk &ge; 0)</option>
          </select>

          <div className="flex flex-wrap items-center gap-1">
            {ALL_ENTITY_TYPES.map((t) => {
              const active = selectedEntityTypes.includes(t);
              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => {
                    onToggleEntityType(t);
                  }}
                  className={`rounded-md px-2 py-1 text-[11px] font-medium ${
                    active
                      ? 'bg-teal-600 text-white'
                      : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                  }`}
                >
                  {t}
                </button>
              );
            })}
          </div>
        </div>

        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Main Graph + Node List */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="space-y-3 lg:col-span-3">
          <GraphCanvas
            nodes={nodes}
            edges={edges}
            darkMode={darkMode}
            onSelectNode={(node) => {
              onSelectNode(node);
              onExpandNode(node.id);
            }}
          />

          {/* Replay Timeline Slider */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 font-semibold">
                <History className="h-4 w-4 text-amber-500" />
                <span>Time-Travel Replay</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!bounds || maxMs <= minMs}
                  onClick={() => {
                    if (!bounds) return;
                    if (!replayAt) {
                      onChangeReplayAt(bounds.min_ts);
                    }
                    setPlaying((prev) => !prev);
                  }}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 px-2.5 py-1 font-medium disabled:opacity-40 dark:border-slate-700"
                >
                  {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                  {playing ? 'Pause' : 'Play'}
                </button>
                {([1, 10, 100] as const).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => {
                      setSpeed(s);
                    }}
                    className={`rounded px-2 py-1 font-mono ${
                      speed === s
                        ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                        : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                    }`}
                  >
                    {s}x
                  </button>
                ))}
              </div>
            </div>

            {bounds ? (
              <div className="space-y-1">
                <input
                  data-testid="replay-slider"
                  type="range"
                  min={minMs}
                  max={Math.max(minMs + 1, maxMs)}
                  value={Math.min(Math.max(currentMs, minMs), Math.max(minMs + 1, maxMs))}
                  onChange={(e) => {
                    setPlaying(false);
                    const nextMs = Number(e.target.value);
                    onChangeReplayAt(new Date(nextMs).toISOString());
                  }}
                  className="w-full accent-amber-500"
                />
                <div className="flex justify-between font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  <span>{new Date(minMs).toLocaleTimeString()}</span>
                  <span>
                    {replayAt
                      ? new Date(replayAt).toISOString()
                      : `Live (${String(nodes.length)} nodes)`}
                  </span>
                  <span>{new Date(maxMs).toLocaleTimeString()}</span>
                </div>
              </div>
            ) : (
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Ingest events to enable timeline replay.
              </div>
            )}
          </div>
        </div>

        {/* Rendered Entity Directory (mirrors live graph nodes & colors) */}
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            Graph Nodes ({nodes.length} / Edges: {edges.length})
          </h3>
          {graph?.capped && (
            <div className="mb-2 rounded bg-amber-50 px-2 py-1 text-[11px] text-amber-800 dark:bg-amber-950 dark:text-amber-200">
              Showing top 300 nodes (filter or search to focus).
            </div>
          )}
          <div className="max-h-[460px] space-y-2 overflow-y-auto">
            {userNodes.map((node) => {
              const visual = getNodeVisualSpec(node);
              return (
                <button
                  key={node.id}
                  type="button"
                  data-testid={`graph-node-${node.label}`}
                  data-color={visual.color}
                  data-status={node.status ?? 'ACTIVE'}
                  onClick={() => {
                    onSelectNode(node);
                    onExpandNode(node.id);
                  }}
                  className="flex w-full items-center justify-between rounded-lg border border-slate-200 p-2.5 text-left text-xs hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800"
                >
                  <div className="flex items-center gap-2">
                    <span
                      className="h-3 w-3 shrink-0 rounded-full"
                      style={{ backgroundColor: visual.color }}
                    />
                    <span className="font-mono font-medium">{node.label}</span>
                  </div>
                  <span className="font-semibold">
                    {node.risk ?? 0} · {node.status ?? 'ACTIVE'}
                  </span>
                </button>
              );
            })}
            {userNodes.length === 0 && (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No user nodes match the current filter/timestamp.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
