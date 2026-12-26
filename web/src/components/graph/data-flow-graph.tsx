"use client";

import { useEffect, useMemo } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type NodeTypes,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { ChevronDown, ChevronUp, LockKeyhole } from "lucide-react";
import { SensitivityBadge, TrustBadge } from "@/components/provenance-badges";
import { cn } from "@/lib/utils";
import {
  evidenceMeta,
  nodeTypeMeta,
  provenanceNodeSubtitle,
  provenanceNodeTitle,
  relationshipLabel,
} from "@/lib/provenance";
import type { ProvenanceNode, ProvenanceRelationship } from "@/lib/types";

interface ProvNodeData extends Record<string, unknown> {
  node: ProvenanceNode;
  expanded: boolean;
  selected: boolean;
  highlightFindings: boolean;
  onToggle: (id: string) => void;
}

type ProvFlowNode = Node<ProvNodeData, "provNode">;

const COLUMN_BY_TYPE: Record<string, number> = {
  agent: 0,
  external_content: 1,
  resource: 1,
  memory: 1,
  tool: 2,
  policy: 3,
  approval: 3,
  destination: 4,
  finding: 5,
};

const COLUMN_STEP = 288;
const ROW_STEP = 188;
const EXPANDED_ROW_STEP = 380;
const TRACE_GAP = 84;

function scalarEntries(meta: Record<string, unknown> | null | undefined, limit = 5): Array<[string, string]> {
  if (!meta) return [];
  const out: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(meta)) {
    if (value === null || value === undefined) continue;
    if (typeof value === "string") {
      if (value.length > 0) out.push([key, value.length > 72 ? `${value.slice(0, 70)}…` : value]);
    } else if (typeof value === "number" || typeof value === "boolean") {
      out.push([key, String(value)]);
    } else if (Array.isArray(value) && value.length > 0 && value.every((v) => typeof v === "string")) {
      out.push([key, value.length > 4 ? `${value.slice(0, 4).join(", ")}…` : value.join(", ")]);
    }
    if (out.length >= limit) break;
  }
  return out;
}

function ProvNode({ data }: NodeProps<ProvFlowNode>) {
  const { node, expanded, selected, highlightFindings, onToggle } = data;
  const meta = nodeTypeMeta(node.node_type);
  const Icon = meta.icon;
  const title = provenanceNodeTitle(node);
  const subtitle = provenanceNodeSubtitle(node);
  const isFinding = node.node_type === "finding";
  const highlighted = isFinding && highlightFindings;
  const borderColor = selected ? "#38bdf8" : highlighted ? "#f87171" : isFinding ? "rgba(248,113,113,0.55)" : `${meta.color}66`;
  const riskTint =
    highlighted || isFinding
      ? "linear-gradient(180deg, rgba(239,68,68,0.14), rgba(11,17,25,0) 52%)"
      : `linear-gradient(180deg, ${meta.background}, rgba(11,17,25,0) 52%)`;
  const fields = scalarEntries(node.metadata);

  return (
    <div
      className={cn(
        "as-node-shell w-[248px] rounded-xl border bg-[#0b1119] shadow-[0_18px_40px_-22px_rgba(0,0,0,0.9)] transition-shadow",
        highlighted && "shadow-[0_0_0_1px_rgba(248,113,113,0.55),0_0_34px_-10px_rgba(248,113,113,0.65)]",
      )}
      style={{ borderColor, backgroundImage: riskTint }}
      data-testid={`prov-node-${node.id}`}
      data-node-type={node.node_type}
      data-highlighted={highlighted ? "true" : "false"}
      data-selected={selected ? "true" : "false"}
      aria-label={`${meta.label}: ${title}`}
    >
      <Handle type="target" position={Position.Left} className="!size-2 !border-0 !bg-[#31445a]" />
      <div className="p-3">
        <div className="flex items-start gap-2.5">
          <span
            className="flex size-8 shrink-0 items-center justify-center rounded-lg border"
            style={{ borderColor: `${meta.color}55`, backgroundColor: meta.background, color: meta.color }}
          >
            <Icon className="size-4" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-1.5">
              <span className="truncate text-[9px] font-semibold uppercase tracking-[0.15em]" style={{ color: meta.color }}>
                {meta.label}
              </span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  onToggle(node.id);
                }}
                className="nodrag nopan -mr-1 -mt-1 flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200"
                aria-label={expanded ? `Collapse ${title}` : `Expand ${title}`}
                aria-expanded={expanded}
              >
                {expanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
              </button>
            </div>
            <div className="mt-0.5 line-clamp-2 break-words text-xs font-semibold leading-snug text-slate-100" title={title}>
              {title}
            </div>
            <div className="mt-0.5 line-clamp-2 text-[10px] leading-snug text-slate-500" title={subtitle}>
              {subtitle}
            </div>
          </div>
        </div>

        <div className="mt-2.5 flex flex-wrap items-center gap-1">
          <SensitivityBadge value={node.sensitivity} compact />
          <TrustBadge value={node.trust} compact />
          <span className="ml-auto rounded border border-border/70 bg-[#060a10] px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-slate-400">
            {node.confidence ? `${node.confidence.charAt(0).toUpperCase()}${node.confidence.slice(1)} conf.` : "Unknown conf."}
          </span>
        </div>

        {expanded && (
          <div className="nodrag mt-2 space-y-1 rounded-lg border border-border/70 bg-[#060a10] p-2 text-[10px] leading-relaxed">
            <div className="flex items-center gap-1.5 text-slate-500">
              <LockKeyhole className="size-3" />
              Sanitised metadata only
            </div>
            {fields.length > 0 ? (
              fields.map(([key, value]) => (
                <div key={key} className="flex items-start justify-between gap-2 border-t border-border/50 pt-1 first:border-t-0 first:pt-0">
                  <span className="shrink-0 font-mono text-slate-500">{key}</span>
                  <span className="break-all text-right font-mono text-slate-300">{value}</span>
                </div>
              ))
            ) : (
              <div className="text-slate-500">No scalar metadata recorded.</div>
            )}
            <div className="border-t border-border/50 pt-1 font-mono text-[9px] text-slate-600">node: {node.id}</div>
          </div>
        )}
      </div>
      <Handle type="source" position={Position.Right} className="!size-2 !border-0 !bg-[#31445a]" />
    </div>
  );
}

const NODE_TYPES = { provNode: ProvNode } as unknown as NodeTypes;

function buildElements(
  nodes: ProvenanceNode[],
  relationships: ProvenanceRelationship[],
  expandedIds: Set<string>,
  selectedNodeId: string | null,
  highlightFindings: boolean,
  onToggle: (id: string) => void,
): { nodes: ProvFlowNode[]; edges: Edge[] } {
  const byTrace = new Map<string, ProvenanceNode[]>();
  for (const node of nodes) {
    const list = byTrace.get(node.trace_id || "unknown") ?? [];
    list.push(node);
    byTrace.set(node.trace_id || "unknown", list);
  }
  const sortedTraces = Array.from(byTrace.keys()).sort((a, b) => a.localeCompare(b));
  const positioned: ProvFlowNode[] = [];
  let traceTop = 0;

  for (const trace of sortedTraces) {
    const list = byTrace.get(trace) ?? [];
    const columns = new Map<number, ProvenanceNode[]>();
    for (const node of list) {
      const col = COLUMN_BY_TYPE[node.node_type] ?? 2;
      const colList = columns.get(col) ?? [];
      colList.push(node);
      columns.set(col, colList);
    }
    // Stack each column independently so an expanded card pushes the cards below it
    // down instead of overlapping them. Cards are not draggable; the canvas pans.
    let maxBottom = traceTop + ROW_STEP;
    for (const [col, colList] of columns.entries()) {
      colList.sort((a, b) => {
        const time = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
        if (time !== 0) return time;
        return provenanceNodeTitle(a).localeCompare(provenanceNodeTitle(b));
      });
      let y = traceTop;
      for (const node of colList) {
        const expanded = expandedIds.has(node.id);
        positioned.push({
          id: node.id,
          type: "provNode",
          position: { x: col * COLUMN_STEP, y },
          data: {
            node,
            expanded,
            selected: node.id === selectedNodeId,
            highlightFindings,
            onToggle,
          },
          draggable: false,
          connectable: false,
          zIndex: 10,
        });
        y += expanded ? EXPANDED_ROW_STEP : ROW_STEP;
      }
      maxBottom = Math.max(maxBottom, y);
    }
    traceTop = maxBottom + TRACE_GAP;
  }

  const known = new Set(nodes.map((n) => n.id));
  const edges: Edge[] = [];
  for (const rel of relationships) {
    if (!known.has(rel.source_node_id) || !known.has(rel.destination_node_id)) continue;
    if (rel.source_node_id === rel.destination_node_id) continue;
    const em = evidenceMeta(rel.evidence_type);
    const label = relationshipLabel(rel.relationship_type);
    edges.push({
      id: rel.id,
      source: rel.source_node_id,
      target: rel.destination_node_id,
      type: "smoothstep",
      label,
      data: { relationship: rel },
      style: {
        stroke: em.color,
        strokeWidth: rel.evidence_type === "direct_observation" ? 1.9 : 1.6,
        strokeDasharray: em.dash,
      },
      labelStyle: { fill: em.color, fontSize: 9, fontWeight: 600 },
      labelBgStyle: { fill: "#070c12", fillOpacity: 0.92 },
      labelBgPadding: [4, 2],
      labelBgBorderRadius: 4,
      markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color: em.color },
    });
  }
  return { nodes: positioned, edges };
}

interface FlowCanvasProps {
  nodes: ProvFlowNode[];
  edges: Edge[];
  onSelect: (id: string) => void;
  focusRequest: number;
}

function FlowCanvas({ nodes, edges, onSelect, focusRequest }: FlowCanvasProps) {
  const flow = useReactFlow();
  useEffect(() => {
    if (focusRequest <= 0) return;
    const timer = window.setTimeout(() => {
      try {
        void flow.fitView({ duration: 350, padding: 0.2, maxZoom: 1.05 });
      } catch {
        // The canvas may not be ready yet.
      }
    }, 50);
    return () => window.clearTimeout(timer);
  }, [focusRequest, flow]);

  return (
    <ReactFlow
      nodes={nodes}
      edges={edges}
      nodeTypes={NODE_TYPES}
      onNodeClick={(_, node) => onSelect(node.id)}
      fitView
      fitViewOptions={{ padding: 0.2, maxZoom: 1.05 }}
      minZoom={0.12}
      maxZoom={2}
      nodesConnectable={false}
      panOnScroll
      proOptions={{ hideAttribution: true }}
      colorMode="dark"
      className="bg-transparent"
    >
      <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#223044" />
      <Controls showInteractive={false} position="bottom-left" />
      <MiniMap
        pannable
        zoomable
        position="bottom-right"
        maskColor="rgba(6,8,12,0.72)"
        nodeColor={(node) => {
          const typed = node as ProvFlowNode;
          const n = typed.data?.node;
          if (n?.node_type === "finding") return "#ef4444";
          return nodeTypeMeta(n?.node_type).color;
        }}
        nodeStrokeWidth={0}
        style={{ width: 132, height: 88 }}
      />
    </ReactFlow>
  );
}

interface DataFlowGraphProps {
  nodes: ProvenanceNode[];
  relationships: ProvenanceRelationship[];
  expandedIds: Set<string>;
  selectedNodeId: string | null;
  onToggle: (id: string) => void;
  onSelect: (id: string) => void;
  highlightFindings: boolean;
  focusRequest: number;
  heightClass?: string;
  className?: string;
}

export function DataFlowGraph({
  nodes,
  relationships,
  expandedIds,
  selectedNodeId,
  onToggle,
  onSelect,
  highlightFindings,
  focusRequest,
  heightClass = "h-[660px]",
  className,
}: DataFlowGraphProps) {
  const { nodes: flowNodes, edges } = useMemo(
    () => buildElements(nodes, relationships, expandedIds, selectedNodeId, highlightFindings, onToggle),
    [nodes, relationships, expandedIds, selectedNodeId, highlightFindings, onToggle],
  );

  return (
    <div className={cn("relative w-full overflow-hidden bg-[#070c12]", heightClass, className)} data-testid="data-flow-canvas">
      <ReactFlowProvider>
        <FlowCanvas nodes={flowNodes} edges={edges} onSelect={onSelect} focusRequest={focusRequest} />
      </ReactFlowProvider>
    </div>
  );
}
