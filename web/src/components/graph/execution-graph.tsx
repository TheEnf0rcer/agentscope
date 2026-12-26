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
import { ChevronDown, ChevronUp } from "lucide-react";
import { eventMeta, eventStatusTone } from "@/components/event-meta";
import { OriginBadge } from "@/components/provenance-badges";
import { riskTone } from "@/lib/format";
import type { ExecutionEvent, TraceEdge } from "@/lib/types";
import { cn } from "@/lib/utils";

interface EventNodeData extends Record<string, unknown> {
  event: ExecutionEvent;
  expanded: boolean;
  onToggle: (spanId: string) => void;
}

type EventFlowNode = Node<EventNodeData, "eventNode">;

function EventNode({ data, selected }: NodeProps<EventFlowNode>) {
  const { event, expanded, onToggle } = data;
  const meta = eventMeta(event.type);
  const Icon = meta.icon;
  const failed = event.status === "blocked" || event.status === "error";
  const borderColor = selected ? "#38bdf8" : failed ? "rgba(248,113,113,0.7)" : `${meta.color}66`;
  const attrs = event.attributes ?? {};
  const scalarAttrs = Object.entries(attrs)
    .filter(([, value]) => value !== null && value !== undefined && ["string", "number", "boolean"].includes(typeof value))
    .slice(0, 4);

  return (
    <div
      className="as-node-shell w-[252px] rounded-xl border bg-[#0b1119] shadow-[0_18px_40px_-22px_rgba(0,0,0,0.9)] transition-shadow"
      style={{
        borderColor,
        backgroundImage: failed
          ? "linear-gradient(180deg, rgba(239,68,68,0.09), rgba(11,17,25,0) 46%)"
          : `linear-gradient(180deg, ${meta.bg}, rgba(11,17,25,0) 46%)`,
      }}
    >
      <Handle type="target" position={Position.Left} />
      <div className="p-3">
        <div className="flex items-start gap-2.5">
          <span
            className="flex size-8 shrink-0 items-center justify-center rounded-lg border"
            style={{ borderColor: `${meta.color}55`, backgroundColor: meta.bg, color: meta.color }}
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
                  onToggle(event.span_id);
                }}
                className="nodrag nopan -mr-1 -mt-1 flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-200"
                aria-label={expanded ? `Collapse ${event.title || meta.label}` : `Expand ${event.title || meta.label}`}
                aria-expanded={expanded}
              >
                {expanded ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
              </button>
            </div>
            <div className="mt-0.5 line-clamp-2 text-xs font-semibold leading-snug text-slate-100" title={event.title || meta.label}>
              {event.title || meta.label}
            </div>
          </div>
        </div>

        {expanded ? (
          <div className="nodrag mt-2.5 space-y-1.5 rounded-lg border border-border/70 bg-[#060a10] p-2 text-[10px] leading-relaxed">
            {event.summary && <div className="line-clamp-4 text-slate-400">{event.summary}</div>}
            {scalarAttrs.length > 0 && (
              <div className={cn("space-y-1", event.summary && "border-t border-border/60 pt-1.5")}>
                {scalarAttrs.map(([key, value]) => (
                  <div key={key} className="flex items-start justify-between gap-2">
                    <span className="shrink-0 font-mono text-slate-500">{key}</span>
                    <span className="break-all text-right font-mono text-slate-300">{String(value).slice(0, 80)}</span>
                  </div>
                ))}
              </div>
            )}
            {!event.summary && scalarAttrs.length === 0 && <div className="text-slate-500">No additional attributes on this event.</div>}
          </div>
        ) : (
          event.summary && <p className="mt-2 line-clamp-2 text-[10px] leading-relaxed text-slate-500">{event.summary}</p>
        )}

        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          {event.status && (
            <span className={cn("rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide", eventStatusTone(event.status))}>{event.status}</span>
          )}
          {event.risk && (
            <span className={cn("rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide", riskTone(event.risk))}>{event.risk}</span>
          )}
          <OriginBadge origin={event.origin} />
          {event.duration_ms > 0 && <span className="ml-auto font-mono text-[9px] text-slate-500">{event.duration_ms} ms</span>}
        </div>
      </div>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}

const NODE_TYPES = { eventNode: EventNode } as unknown as NodeTypes;

const COLUMN_STEP = 340;
const ROW_STEP = 178;

function effectiveEdges(events: ExecutionEvent[], edges: TraceEdge[]): TraceEdge[] {
  const ids = new Set(events.map((event) => event.span_id));
  const seen = new Set<string>();
  const result: TraceEdge[] = [];
  const add = (source: string, target: string) => {
    if (!source || !target || source === target) return;
    if (!ids.has(source) || !ids.has(target)) return;
    const id = `${source}->${target}`;
    if (seen.has(id)) return;
    seen.add(id);
    result.push({ id, source, target });
  };
  for (const edge of edges ?? []) add(edge.source, edge.target);
  for (const event of events) {
    if (event.parent_span_id) add(event.parent_span_id, event.span_id);
  }
  return result;
}

function buildFlowElements(
  events: ExecutionEvent[],
  edges: TraceEdge[],
  expandedIds: Set<string>,
  onToggle: (spanId: string) => void,
): { nodes: EventFlowNode[]; edges: Edge[] } {
  const bySpan = new Map(events.map((event) => [event.span_id, event]));
  const parentOf = new Map<string, string>();
  for (const event of events) {
    if (event.parent_span_id && bySpan.has(event.parent_span_id) && event.parent_span_id !== event.span_id) {
      parentOf.set(event.span_id, event.parent_span_id);
    }
  }

  const depthCache = new Map<string, number>();
  const visiting = new Set<string>();
  const getDepth = (spanId: string): number => {
    if (depthCache.has(spanId)) return depthCache.get(spanId) as number;
    if (visiting.has(spanId)) return 0;
    visiting.add(spanId);
    const parent = parentOf.get(spanId);
    const depth = parent ? Math.min(getDepth(parent) + 1, 12) : 0;
    visiting.delete(spanId);
    depthCache.set(spanId, depth);
    return depth;
  };

  const columns = new Map<number, ExecutionEvent[]>();
  for (const event of events) {
    const depth = getDepth(event.span_id);
    const list = columns.get(depth) ?? [];
    list.push(event);
    columns.set(depth, list);
  }
  for (const list of columns.values()) {
    list.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime() || a.span_id.localeCompare(b.span_id));
  }
  const maxRows = Math.max(1, ...Array.from(columns.values()).map((list) => list.length));

  const nodes: EventFlowNode[] = [];
  const sortedDepths = Array.from(columns.keys()).sort((a, b) => a - b);
  for (const depth of sortedDepths) {
    const list = columns.get(depth) ?? [];
    const offsetY = ((maxRows - list.length) * ROW_STEP) / 2;
    list.forEach((event, rowIndex) => {
      nodes.push({
        id: event.span_id,
        type: "eventNode",
        position: { x: depth * COLUMN_STEP, y: offsetY + rowIndex * ROW_STEP },
        data: { event, expanded: expandedIds.has(event.span_id), onToggle },
        draggable: false,
        connectable: false,
      });
    });
  }

  const flowEdges: Edge[] = effectiveEdges(events, edges).map((edge) => {
    const target = bySpan.get(edge.target);
    const risky = Boolean(target && (target.status === "blocked" || target.status === "error" || target.risk === "high" || target.risk === "critical"));
    const color = risky ? "#f87171" : "#3b4b60";
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      type: "smoothstep",
      style: { stroke: color, strokeWidth: risky ? 1.8 : 1.4 },
      markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14, color },
    };
  });

  return { nodes, edges: flowEdges };
}

export interface FocusRequest {
  spanId: string;
  nonce: number;
}

interface ExecutionGraphProps {
  events: ExecutionEvent[];
  edges: TraceEdge[];
  expandedIds: Set<string>;
  onToggle: (spanId: string) => void;
  onSelect: (event: ExecutionEvent) => void;
  focusRequest?: FocusRequest | null;
  heightClass?: string;
  className?: string;
}

interface FlowCanvasProps {
  nodes: EventFlowNode[];
  flowEdges: Edge[];
  onSelect: (event: ExecutionEvent) => void;
  focusRequest?: FocusRequest | null;
}

function FlowCanvas({ nodes, flowEdges, onSelect, focusRequest }: FlowCanvasProps) {
  const flow = useReactFlow();

  useEffect(() => {
    if (!focusRequest?.spanId) return;
    const timer = window.setTimeout(() => {
      try {
        void flow.fitView({ nodes: [{ id: focusRequest.spanId }], duration: 350, padding: 0.8, maxZoom: 1.2 });
      } catch {
        // node disappeared between render and focus
      }
    }, 40);
    return () => window.clearTimeout(timer);
  }, [focusRequest, flow]);

  return (
    <ReactFlow
      nodes={nodes}
      edges={flowEdges}
      nodeTypes={NODE_TYPES}
      onNodeClick={(_, node) => {
        const typed = node as EventFlowNode;
        onSelect(typed.data.event);
      }}
      fitView
      fitViewOptions={{ padding: 0.2, maxZoom: 1.05 }}
      minZoom={0.2}
      maxZoom={2}
      nodesDraggable={false}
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
          const typed = node as EventFlowNode;
          if (typed.data?.event?.status === "blocked" || typed.data?.event?.status === "error") return "#ef4444";
          return eventMeta(typed.data?.event?.type).color;
        }}
        nodeStrokeWidth={0}
        style={{ width: 132, height: 88 }}
      />
    </ReactFlow>
  );
}

export function ExecutionGraph({ events, edges, expandedIds, onToggle, onSelect, focusRequest, heightClass = "h-[640px]", className }: ExecutionGraphProps) {
  const { nodes, edges: flowEdges } = useMemo(
    () => buildFlowElements(events, edges, expandedIds, onToggle),
    [events, edges, expandedIds, onToggle],
  );

  return (
    <div className={cn("relative w-full overflow-hidden bg-[#070c12]", heightClass, className)}>
      <ReactFlowProvider>
        <FlowCanvas onSelect={onSelect} focusRequest={focusRequest} nodes={nodes} flowEdges={flowEdges} />
      </ReactFlowProvider>
    </div>
  );
}

