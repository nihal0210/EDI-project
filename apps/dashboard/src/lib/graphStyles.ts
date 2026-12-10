import type { EntityType, RiskStatus } from '@watchtower/shared';

export const RISK_COLORS: Record<RiskStatus, string> = {
  ACTIVE: '#14b8a6',
  SUSPICIOUS: '#f59e0b',
  CRITICAL: '#dc2626',
};

export type CytoscapeNodeShape =
  'ellipse' | 'round-rectangle' | 'diamond' | 'rectangle' | 'hexagon';

export interface NodeVisualSpec {
  color: string;
  shape: CytoscapeNodeShape;
  size: number;
}

const DEFAULT_ENTITY_COLOR: Record<Exclude<EntityType, 'USER'>, string> = {
  SESSION: '#0ea5e9',
  DEVICE: '#6366f1',
  IP: '#64748b',
  RESOURCE: '#8b5cf6',
  SERVER: '#0f766e',
};

const ENTITY_SHAPES: Record<EntityType, CytoscapeNodeShape> = {
  USER: 'ellipse',
  SESSION: 'ellipse',
  DEVICE: 'round-rectangle',
  IP: 'diamond',
  RESOURCE: 'rectangle',
  SERVER: 'hexagon',
};

const ENTITY_SIZES: Record<EntityType, number> = {
  USER: 40,
  SESSION: 24,
  DEVICE: 30,
  IP: 30,
  RESOURCE: 32,
  SERVER: 42,
};

export function statusFromRiskScore(risk?: number, explicitStatus?: RiskStatus): RiskStatus {
  if (explicitStatus) return explicitStatus;
  const score = risk ?? 0;
  if (score >= 70) return 'CRITICAL';
  if (score >= 30) return 'SUSPICIOUS';
  return 'ACTIVE';
}

export function getNodeVisualSpec(input: {
  type: EntityType;
  risk?: number;
  status?: RiskStatus;
}): NodeVisualSpec {
  const shape = ENTITY_SHAPES[input.type];
  const size = ENTITY_SIZES[input.type];

  if (input.type === 'USER') {
    const resolvedStatus = statusFromRiskScore(input.risk, input.status);
    return {
      color: RISK_COLORS[resolvedStatus],
      shape,
      size,
    };
  }

  return {
    color: DEFAULT_ENTITY_COLOR[input.type],
    shape,
    size,
  };
}
