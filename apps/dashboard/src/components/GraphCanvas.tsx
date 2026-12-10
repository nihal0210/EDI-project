import { useEffect, useRef } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import type { GraphEdgeDto, GraphNodeDto } from '../lib/api.js';
import { getNodeVisualSpec } from '../lib/graphStyles.js';

export interface GraphCanvasProps {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
  darkMode: boolean;
  onSelectNode: (node: GraphNodeDto) => void;
}

export function GraphCanvas({ nodes, edges, darkMode, onSelectNode }: GraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const onSelectRef = useRef(onSelectNode);
  onSelectRef.current = onSelectNode;

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const cy = cytoscape({
      container,
      elements: [],
      style: [
        {
          selector: 'node',
          style: {
            'background-color': 'data(color)',
            shape: 'ellipse',
            width: 'data(size)',
            height: 'data(size)',
            label: 'data(label)',
            color: darkMode ? '#e2e8f0' : '#0f172a',
            'font-size': 11,
            'text-valign': 'bottom',
            'text-margin-y': 5,
            'border-width': 2,
            'border-color': darkMode ? '#0f172a' : '#ffffff',
          },
        },
        { selector: 'node[entityType="DEVICE"]', style: { shape: 'round-rectangle' } },
        { selector: 'node[entityType="IP"]', style: { shape: 'diamond' } },
        { selector: 'node[entityType="RESOURCE"]', style: { shape: 'rectangle' } },
        { selector: 'node[entityType="SERVER"]', style: { shape: 'hexagon' } },
        {
          selector: 'edge',
          style: {
            width: 1.8,
            'line-color': darkMode ? '#475569' : '#94a3b8',
            'target-arrow-color': darkMode ? '#475569' : '#94a3b8',
            'target-arrow-shape': 'triangle',
            'curve-style': 'bezier',
            label: 'data(relation)',
            'font-size': 9,
            color: darkMode ? '#94a3b8' : '#475569',
          },
        },
      ],
      layout: { name: 'cose', animate: false },
    });

    cy.on('tap', 'node', (evt) => {
      const target = evt.target as cytoscape.NodeSingular;
      const raw = target.data('rawNode') as GraphNodeDto | undefined;
      if (raw) {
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
        'border-color': darkMode ? '#0f172a' : '#ffffff',
      })
      .selector('edge')
      .style({
        'line-color': darkMode ? '#475569' : '#94a3b8',
        'target-arrow-color': darkMode ? '#475569' : '#94a3b8',
        color: darkMode ? '#94a3b8' : '#475569',
      })
      .update();
  }, [darkMode]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    const nodeIds = new Set(nodes.map((n) => n.id));
    const elements: ElementDefinition[] = [
      ...nodes.map((node) => {
        const visual = getNodeVisualSpec(node);
        return {
          data: {
            id: node.id,
            label: node.label,
            entityType: node.type,
            color: visual.color,
            shape: visual.shape,
            size: visual.size,
            rawNode: node,
          },
        };
      }),
      ...edges
        .filter((e) => nodeIds.has(e.src) && nodeIds.has(e.dst))
        .map((edge) => ({
          data: {
            id: edge.id,
            source: edge.src,
            target: edge.dst,
            relation: edge.relation,
          },
        })),
    ];

    cy.batch(() => {
      cy.elements().remove();
      cy.add(elements);
    });

    if (nodes.length > 0) {
      cy.layout({ name: 'cose', animate: false, padding: 30 }).run();
    }
  }, [nodes, edges]);

  return (
    <div
      ref={containerRef}
      data-testid="cytoscape-canvas"
      className="h-[480px] w-full rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900"
    />
  );
}
