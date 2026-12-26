"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  ArrowLeftRight,
  Ban,
  Braces,
  Clock3,
  ExternalLink,
  GitBranch,
  Info,
  Layers,
  ListTree,
  RefreshCw,
  Timer,
  Workflow,
  Wrench,
} from "lucide-react";
import { EventStatusBadge, RiskBadge } from "@/components/badges";
import { EventTimeline } from "@/components/event-timeline";
import { eventMeta } from "@/components/event-meta";
import { ExecutionGraph, type FocusRequest } from "@/components/graph/execution-graph";
import { JsonViewer } from "@/components/json-viewer";
import { PageHeader } from "@/components/page-header";
import { EmptyState, ErrorBanner, Notice, Spinner } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { formatDuration, formatRelative, formatTimestamp } from "@/lib/format";
import { useLoader, useUrlParam } from "@/lib/hooks";
import type { ExecutionEvent, TraceCompare, TraceDetail, TraceDiff, TraceSummary } from "@/lib/types";
import { cn } from "@/lib/utils";
import { useLiveRefresh } from "@/lib/ws";

type GraphData = { kind: "single"; detail: TraceDetail } | { kind: "compare"; compare: TraceCompare };

function SummaryPill({ icon: Icon, label, value, tone = "slate" }: { icon: typeof Activity; label: string; value: string | number; tone?: "slate" | "red" | "cyan" | "violet" }) {
  const toneClass =
    tone === "red"
      ? "border-red-500/25 bg-red-500/[0.07] text-red-200"
      : tone === "cyan"
        ? "border-cyan-500/20 bg-cyan-500/[0.06] text-cyan-100"
        : tone === "violet"
          ? "border-violet-500/20 bg-violet-500/[0.06] text-violet-100"
          : "border-border bg-[#080d14] text-slate-300";
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[11px]", toneClass)}>
      <Icon className="size-3.5 opacity-70" />
      <span className="text-slate-400">{label}</span>
      <span className="font-mono font-semibold">{value}</span>
    </span>
  );
}

function TraceSummaryStrip({ detail, badge }: { detail: TraceDetail; badge?: string }) {
  const trace = detail.trace;
  const otlpUrl = detail.otlp_url || `/api/v1/traces/${encodeURIComponent(trace.trace_id)}/otlp`;
  return (
    <Card>
      <CardContent className="p-4">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex min-w-0 items-start gap-3">
            {badge && (
              <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-500/10 font-mono text-xs font-bold text-cyan-200">
                {badge}
              </span>
            )}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="truncate text-sm font-semibold text-white" title={trace.title}>
                  {trace.title || "Untitled trace"}
                </h2>
                <EventStatusBadge status={trace.status} />
                {trace.max_risk && <RiskBadge risk={trace.max_risk} />}
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-500">
                <span>{trace.agent_id || "unknown agent"}</span>
                <span>·</span>
                <span className="max-w-[180px] truncate font-mono">{trace.session_id || "no session"}</span>
                <span>·</span>
                <span title={formatTimestamp(trace.started_at)}>{formatRelative(trace.started_at)}</span>
                <span>·</span>
                <span className="font-mono text-[10px] text-slate-600" title={trace.trace_id}>
                  {trace.trace_id}
                </span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <SummaryPill icon={Layers} label="Events" value={trace.event_count} />
            <SummaryPill icon={Wrench} label="Tool calls" value={trace.tool_calls} tone="cyan" />
            <SummaryPill icon={Ban} label="Blocked" value={trace.blocked_calls} tone={trace.blocked_calls > 0 ? "red" : "slate"} />
            <SummaryPill icon={Timer} label="Duration" value={formatDuration(trace.duration_ms)} />
            <Button variant="outline" size="sm" asChild>
              <a href={otlpUrl} target="_blank" rel="noreferrer">
                <Braces />
                OTLP JSON
              </a>
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

function DiffTile({
  label,
  a,
  b,
  delta,
  format,
  higherIsBad = false,
}: {
  label: string;
  a: string | number;
  b: string | number;
  delta?: number;
  format?: (value: number) => string;
  higherIsBad?: boolean;
}) {
  const deltaTone =
    delta === undefined || delta === 0
      ? "text-slate-500"
      : higherIsBad
        ? delta > 0
          ? "text-red-300"
          : "text-emerald-300"
        : delta > 0
          ? "text-cyan-300"
          : "text-slate-400";
  return (
    <div className="rounded-lg border border-border bg-[#080d14] px-3 py-2.5">
      <div className="text-[9px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-1.5 flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5 font-mono">
        <span className="text-[9px] text-slate-600">A</span>
        <span className="text-base font-semibold text-white">{a}</span>
        <span className="text-[10px] text-slate-600">→</span>
        <span className="text-[9px] text-slate-600">B</span>
        <span className="text-base font-semibold text-slate-200">{b}</span>
      </div>
      {delta !== undefined && (
        <div className={cn("mt-1 font-mono text-[10px]", deltaTone)}>
          {delta > 0 ? "+" : ""}
          {format ? format(delta) : delta} vs A
        </div>
      )}
    </div>
  );
}

function ToolChipList({ label, tools, tone }: { label: string; tools: string[]; tone: "amber" | "cyan" | "slate" }) {
  const toneClass =
    tone === "amber"
      ? "border-amber-500/20 bg-amber-500/[0.07] text-amber-100"
      : tone === "cyan"
        ? "border-cyan-500/20 bg-cyan-500/[0.07] text-cyan-100"
        : "border-border bg-[#0b121b] text-slate-300";
  return (
    <div className="rounded-lg border border-border bg-[#080d14] p-3">
      <div className="text-[9px] font-semibold uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-2 flex flex-wrap gap-1.5">
        {tools.length === 0 ? (
          <span className="text-[11px] text-slate-600">None</span>
        ) : (
          tools.map((tool) => (
            <span key={tool} className={cn("rounded-md border px-1.5 py-0.5 font-mono text-[10px]", toneClass)}>
              {tool}
            </span>
          ))
        )}
      </div>
    </div>
  );
}

function DiffSummary({ diff }: { diff: TraceDiff }) {
  const sharedTools = (diff.tools_a ?? []).filter((tool) => (diff.tools_b ?? []).includes(tool));
  return (
    <Card>
      <CardContent className="space-y-3 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold text-slate-100">Trace comparison</div>
            <div className="mt-0.5 text-[11px] text-slate-500">Trace A is the baseline. Trace B is compared against it by the backend.</div>
          </div>
          <span className="rounded-md border border-violet-500/25 bg-violet-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-violet-200">Compare mode</span>
        </div>
        <div className="grid grid-cols-2 gap-2.5 md:grid-cols-3 xl:grid-cols-5">
          <DiffTile label="Events" a={diff.events_a} b={diff.events_b} delta={diff.events_delta} />
          <DiffTile label="Tool calls" a={diff.tool_calls_a} b={diff.tool_calls_b} delta={diff.tool_calls_delta} />
          <DiffTile label="Blocked calls" a={diff.blocked_a} b={diff.blocked_b} delta={diff.blocked_delta} higherIsBad />
          <DiffTile label="Duration" a={formatDuration(diff.duration_a_ms)} b={formatDuration(diff.duration_b_ms)} delta={diff.duration_delta_ms} format={(v) => `${v > 0 ? "+" : ""}${formatDuration(Math.abs(v))}`} />
          <div className="rounded-lg border border-border bg-[#080d14] px-3 py-2.5">
            <div className="text-[9px] font-medium uppercase tracking-[0.12em] text-slate-500">Max risk</div>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <RiskBadge risk={diff.risk_a} />
              <span className="text-[10px] text-slate-600">→</span>
              <RiskBadge risk={diff.risk_b} />
            </div>
          </div>
        </div>
        <div className="grid gap-2.5 md:grid-cols-3">
          <ToolChipList label="Tool calls only in A" tools={diff.tool_calls_only_in_a ?? []} tone="amber" />
          <ToolChipList label="Tool calls only in B" tools={diff.tool_calls_only_in_b ?? []} tone="cyan" />
          <ToolChipList label="Shared tools" tools={sharedTools} tone="slate" />
        </div>
      </CardContent>
    </Card>
  );
}

function MetaTile({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 rounded-lg border border-border/70 bg-[#080d14] px-3 py-2.5", className)}>
      <div className="text-[10px] font-medium uppercase tracking-[0.12em] text-slate-500">{label}</div>
      <div className="mt-1 break-all text-xs text-slate-200">{children}</div>
    </div>
  );
}

function EventDetailSheet({ event, onClose }: { event: ExecutionEvent | null; onClose: () => void }) {
  const meta = event ? eventMeta(event.type) : null;
  const Icon = meta?.icon;
  return (
    <Sheet open={Boolean(event)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="sm:max-w-[620px]">
        {event && meta && Icon ? (
          <>
            <SheetHeader>
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium"
                  style={{ borderColor: `${meta.color}55`, backgroundColor: meta.bg, color: meta.color }}
                >
                  <Icon className="size-3" />
                  {meta.label}
                </span>
                <EventStatusBadge status={event.status} />
                <RiskBadge risk={event.risk} />
              </div>
              <SheetTitle className="mt-2.5 text-[15px] leading-snug">{event.title || meta.label}</SheetTitle>
              <SheetDescription>{event.summary || "Observable execution event. Private model reasoning is never captured."}</SheetDescription>
            </SheetHeader>
            <SheetBody>
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <MetaTile label="Span ID" className="col-span-2">
                  <span className="font-mono text-[11px]">{event.span_id}</span>
                </MetaTile>
                <MetaTile label="Parent span" className="col-span-2">
                  <span className="font-mono text-[11px]">{event.parent_span_id || "— (root)"}</span>
                </MetaTile>
                <MetaTile label="Timestamp" className="col-span-2">
                  <span className="font-mono text-[11px]">{formatTimestamp(event.timestamp)}</span>
                </MetaTile>
                <MetaTile label="Duration">
                  <span className="font-mono text-[11px]">{formatDuration(event.duration_ms)}</span>
                </MetaTile>
                <MetaTile label="Status">
                  <EventStatusBadge status={event.status} />
                </MetaTile>
                <MetaTile label="Agent">
                  <span>{event.agent_id || "—"}</span>
                </MetaTile>
                <MetaTile label="Session">
                  <span className="font-mono text-[11px]">{event.session_id || "—"}</span>
                </MetaTile>
                <MetaTile label="Server">
                  <span className="font-mono text-[11px]">{event.server_id || "—"}</span>
                </MetaTile>
                <MetaTile label="Trace ID" className="col-span-2 sm:col-span-3">
                  <span className="font-mono text-[11px]">{event.trace_id}</span>
                </MetaTile>
                <MetaTile label="Traffic" className="col-span-2">
                  {event.traffic_id ? (
                    <Link
                      href={`/traffic?traffic=${encodeURIComponent(event.traffic_id)}`}
                      className="inline-flex items-center gap-1 font-mono text-[11px] text-cyan-300 hover:text-cyan-100 hover:underline"
                    >
                      {event.traffic_id}
                      <ExternalLink className="size-3" />
                    </Link>
                  ) : (
                    <span className="text-slate-600">Not linked</span>
                  )}
                </MetaTile>
                <MetaTile label="Decision" className="col-span-2">
                  <span className="font-mono text-[11px]">{event.decision_id || "—"}</span>
                </MetaTile>
              </div>

              <div className="mt-4">
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Sanitized attributes</div>
                <JsonViewer value={event.attributes} maxHeight={360} emptyLabel="No additional attributes on this event." />
              </div>
            </SheetBody>
          </>
        ) : (
          <>
            <SheetHeader>
              <SheetTitle>Event detail</SheetTitle>
              <SheetDescription>No event selected.</SheetDescription>
            </SheetHeader>
            <SheetBody />
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function GraphSkeleton() {
  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-border bg-card p-4">
        <Skeleton className="h-4 w-48" />
        <Skeleton className="mt-2 h-3 w-72" />
      </div>
      <div className="grid gap-4 xl:grid-cols-[310px_minmax(0,1fr)]">
        <div className="rounded-xl border border-border bg-card p-4">
          <Skeleton className="h-4 w-32" />
          <div className="mt-4 space-y-3">
            {Array.from({ length: 7 }).map((_, i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        </div>
        <div className="rounded-xl border border-border bg-card p-4">
          <Skeleton className="h-4 w-40" />
          <Skeleton className="mt-4 h-[580px] w-full" />
        </div>
      </div>
    </div>
  );
}

function TraceOptionLabel({ trace }: { trace: TraceSummary }) {
  return (
    <span className="flex min-w-0 items-center gap-2">
      <span className="truncate">{trace.title || "Untitled trace"}</span>
      <span className="shrink-0 text-slate-500">· {trace.agent_id || "unknown agent"}</span>
      <span className="shrink-0 text-slate-600">· {formatRelative(trace.started_at)}</span>
    </span>
  );
}

export default function GraphPage() {
  const tracesLoader = useLoader((signal) => api.traces(50, signal), [], { intervalMs: 30000 });
  const traces = useMemo(() => tracesLoader.data?.items ?? [], [tracesLoader.data]);

  const [traceParam, setTraceParam, urlReady] = useUrlParam("trace");
  const [compareParam, setCompareParam] = useUrlParam("compare");
  const [traceA, setTraceA] = useState("");
  const [compareB, setCompareB] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<ExecutionEvent | null>(null);
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const [focusRequest, setFocusRequest] = useState<FocusRequest | null>(null);

  const effectiveCompare = compareB && compareB !== traceA ? compareB : "";

  useEffect(() => {
    if (!urlReady) return;
    setTraceA((prev) => (prev === traceParam ? prev : traceParam));
    setCompareB((prev) => (prev === compareParam ? prev : compareParam));
    setSelectedEvent(null);
    setExpandedIds(new Set());
    setFocusRequest(null);
  }, [urlReady, traceParam, compareParam]);

  useEffect(() => {
    if (!urlReady || traceA || traces.length === 0) return;
    const first = traces[0].trace_id;
    setTraceA(first);
    setTraceParam(first);
  }, [urlReady, traceA, traces, setTraceParam]);

  const detailLoader = useLoader<GraphData | null>(
    async (signal) => {
      if (!traceA) return null;
      if (effectiveCompare) {
        const compare = await api.compareTraces(traceA, effectiveCompare, signal);
        return { kind: "compare", compare };
      }
      const detail = await api.trace(traceA, signal);
      return { kind: "single", detail };
    },
    [traceA, effectiveCompare],
    { intervalMs: 30000 },
  );

  const reloadAll = useCallback(() => {
    tracesLoader.reload();
    detailLoader.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tracesLoader.reload, detailLoader.reload]);

  useLiveRefresh(
    () => {
      tracesLoader.reload();
      detailLoader.reload();
    },
    ["event.created", "traffic.updated", "traffic.created", "decision.created", "approval.updated"],
    650,
  );

  const graphData = detailLoader.data;
  const detailA = graphData ? (graphData.kind === "single" ? graphData.detail : graphData.compare.a) : null;
  const detailB = graphData?.kind === "compare" ? graphData.compare.b : null;
  const diff = graphData?.kind === "compare" ? graphData.compare.diff : null;

  const resetViewState = () => {
    setSelectedEvent(null);
    setExpandedIds(new Set());
    setFocusRequest(null);
  };

  const selectTraceA = (value: string) => {
    setTraceA(value);
    setTraceParam(value);
    if (compareB === value) {
      setCompareB("");
      setCompareParam("");
    }
    resetViewState();
  };

  const selectCompareB = (value: string) => {
    const next = value === "none" ? "" : value;
    if (next === traceA) return;
    setCompareB(next);
    setCompareParam(next);
    resetViewState();
  };

  const swapTraces = () => {
    if (!effectiveCompare) return;
    const oldA = traceA;
    const oldB = effectiveCompare;
    setTraceA(oldB);
    setTraceParam(oldB);
    setCompareB(oldA);
    setCompareParam(oldA);
    resetViewState();
  };

  const toggleExpanded = useCallback((spanId: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(spanId)) next.delete(spanId);
      else next.add(spanId);
      return next;
    });
  }, []);

  const handleNodeSelect = useCallback((event: ExecutionEvent) => {
    setSelectedEvent(event);
  }, []);

  const handleTimelineSelect = (event: ExecutionEvent) => {
    setSelectedEvent(event);
    if (!effectiveCompare) {
      setFocusRequest({ spanId: event.span_id, nonce: Date.now() });
    }
  };

  const loadingInitial =
    (tracesLoader.loading && !tracesLoader.data) || Boolean(urlReady && traceA && detailLoader.loading && !graphData && !detailLoader.error);
  const anyRefreshing = tracesLoader.refreshing || detailLoader.refreshing;
  const hasError = Boolean(tracesLoader.error || detailLoader.error);
  const retry = () => {
    if (tracesLoader.error) tracesLoader.retry();
    if (detailLoader.error) detailLoader.retry();
  };

  return (
    <div>
      <PageHeader
        kicker="Trace explorer"
        icon={Workflow}
        title="Execution graph"
        description="Observable execution events joined by trace and parent span ids. Events come from protocol traffic and what your agent explicitly reports. Private model reasoning is never captured."
        actions={
          <>
            <Button variant="outline" size="sm" onClick={reloadAll} disabled={anyRefreshing || loadingInitial}>
              {anyRefreshing ? <Spinner /> : <RefreshCw />}
              Refresh
            </Button>
            <Button variant="secondary" size="sm" asChild>
              <Link href="/traffic">
                <Activity />
                Browse traffic
              </Link>
            </Button>
          </>
        }
      />

      {hasError && (
        <ErrorBanner
          message={tracesLoader.error || detailLoader.error || "Request failed"}
          title={detailLoader.error ? "Could not load this trace" : "Could not load traces"}
          onRetry={retry}
          className="mb-4"
        />
      )}

      {loadingInitial ? (
        <GraphSkeleton />
      ) : traces.length === 0 && !tracesLoader.loading ? (
        <EmptyState
          icon={Workflow}
          title="No execution traces yet"
          description="Traces are built from policy-gated tool calls and observable events posted to POST /api/v1/events. Start the seeded demo or send a tool call through the proxy to generate one."
          action={
            <div className="flex flex-wrap justify-center gap-2">
              <Button variant="secondary" size="sm" asChild>
                <Link href="/lab">Open validation lab</Link>
              </Button>
              <Button size="sm" asChild>
                <Link href="/traffic">Inspect traffic</Link>
              </Button>
            </div>
          }
        />
      ) : (
        <div className="space-y-4">
          <Card>
            <CardContent className="p-4">
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-12 lg:items-end">
                <div className="min-w-0 lg:col-span-6">
                  <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500" htmlFor="trace-a-trigger">
                    Trace A · primary
                  </label>
                  <Select value={traceA || undefined} onValueChange={selectTraceA} disabled={traces.length === 0}>
                    <SelectTrigger id="trace-a-trigger" aria-label="Select primary trace" className="h-10">
                      <SelectValue placeholder="Select a trace" />
                    </SelectTrigger>
                    <SelectContent className="max-w-[min(680px,92vw)]">
                      {traces.map((trace) => (
                        <SelectItem key={trace.trace_id} value={trace.trace_id} className="min-w-0">
                          <TraceOptionLabel trace={trace} />
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="min-w-0 lg:col-span-6">
                  <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500" htmlFor="trace-b-trigger">
                    Compare with trace B · optional
                  </label>
                  <div className="flex items-center gap-2">
                    <Select value={effectiveCompare || "none"} onValueChange={selectCompareB} disabled={traces.length < 2}>
                      <SelectTrigger id="trace-b-trigger" aria-label="Select comparison trace" className="h-10 min-w-0 flex-1">
                        <SelectValue placeholder="No comparison" />
                      </SelectTrigger>
                      <SelectContent className="max-w-[min(680px,92vw)]">
                        <SelectItem value="none">No comparison</SelectItem>
                        {traces
                          .filter((trace) => trace.trace_id !== traceA)
                          .map((trace) => (
                            <SelectItem key={trace.trace_id} value={trace.trace_id} className="min-w-0">
                              <TraceOptionLabel trace={trace} />
                            </SelectItem>
                          ))}
                      </SelectContent>
                    </Select>
                    <Button
                      variant="outline"
                      size="icon"
                      onClick={swapTraces}
                      disabled={!effectiveCompare}
                      aria-label="Swap trace A and trace B"
                      title="Swap A and B"
                    >
                      <ArrowLeftRight />
                    </Button>
                  </div>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] text-slate-600">
                <span className="inline-flex items-center gap-1.5">
                  <Info className="size-3 text-cyan-400/70" />
                  Scroll to zoom · drag background to pan · click a node for sanitized attributes
                </span>
                {effectiveCompare && (
                  <span className="inline-flex items-center gap-1.5 text-violet-300/90">
                    <GitBranch className="size-3" />
                    Side-by-side comparison active
                  </span>
                )}
              </div>
            </CardContent>
          </Card>

          {detailLoader.loading && !graphData && traceA ? (
            <GraphSkeleton />
          ) : !traceA ? (
            <EmptyState icon={Workflow} title="Select a trace" description="Choose a trace above to inspect its execution graph." />
          ) : !graphData ? (
            !detailLoader.error && (
              <Notice tone="info" title="Waiting for trace data">
                The backend did not return trace details for this id.
              </Notice>
            )
          ) : graphData.kind === "single" && detailA ? (
            <>
              <TraceSummaryStrip detail={detailA} />
              <div className="grid gap-4 xl:grid-cols-[310px_minmax(0,1fr)]">
                <Card className="flex min-w-0 flex-col overflow-hidden">
                  <div className="border-b border-border px-4 py-3">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                      <ListTree className="size-3.5 text-cyan-300" />
                      Event timeline
                      <span className="rounded border border-border bg-secondary/60 px-1.5 py-0.5 font-mono text-[10px] font-normal text-slate-400">{detailA.events.length}</span>
                    </div>
                    <p className="mt-1 text-[10px] leading-relaxed text-slate-500">Click an event to focus its node and open details.</p>
                  </div>
                  <div className="scrollbar-thin max-h-[640px] min-h-[240px] overflow-y-auto p-3">
                    <EventTimeline
                      events={detailA.events}
                      startTime={detailA.trace.started_at}
                      selectedId={selectedEvent?.span_id}
                      onSelect={handleTimelineSelect}
                    />
                  </div>
                </Card>
                <Card className="min-w-0 overflow-hidden">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                    <div>
                      <div className="text-xs font-semibold text-slate-100">Execution graph</div>
                      <div className="mt-0.5 text-[10px] text-slate-500">Nodes are observable events; edges come from parent span ids.</div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                      {Object.entries({
                        tool_request: "#22d3ee",
                        policy_evaluation: "#818cf8",
                        tool_response: "#34d399",
                        external_content: "#fbbf24",
                      }).map(([type, color]) => (
                        <span key={type} className="inline-flex items-center gap-1">
                          <span className="size-1.5 rounded-full" style={{ backgroundColor: color }} />
                          {eventMeta(type).shortLabel}
                        </span>
                      ))}
                    </div>
                  </div>
                  {detailA.events.length === 0 ? (
                    <EmptyState icon={Workflow} title="No events in this trace" description="This trace has no observable events yet." className="m-4" />
                  ) : (
                    <ExecutionGraph
                      key={detailA.trace.trace_id}
                      events={detailA.events}
                      edges={detailA.edges}
                      expandedIds={expandedIds}
                      onToggle={toggleExpanded}
                      onSelect={handleNodeSelect}
                      focusRequest={focusRequest}
                      heightClass="h-[640px]"
                    />
                  )}
                </Card>
              </div>
            </>
          ) : graphData.kind === "compare" && detailA && detailB && diff ? (
            <>
              <DiffSummary diff={diff} />
              <div className="grid gap-4 xl:grid-cols-2">
                {[
                  { label: "A", detail: detailA },
                  { label: "B", detail: detailB },
                ].map(({ label, detail }) => (
                  <Card key={label} className="min-w-0 overflow-hidden">
                    <div className="border-b border-border px-4 py-3">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 items-start gap-2.5">
                          <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-500/10 font-mono text-[11px] font-bold text-cyan-200">
                            {label}
                          </span>
                          <div className="min-w-0">
                            <div className="truncate text-xs font-semibold text-white" title={detail.trace.title}>
                              {detail.trace.title || "Untitled trace"}
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[10px] text-slate-500">
                              <span>{detail.trace.agent_id || "unknown agent"}</span>
                              <span>·</span>
                              <span className="truncate font-mono">{detail.trace.session_id || "no session"}</span>
                            </div>
                          </div>
                        </div>
                        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
                          <EventStatusBadge status={detail.trace.status} />
                          {detail.trace.max_risk && <RiskBadge risk={detail.trace.max_risk} />}
                        </div>
                      </div>
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        <SummaryPill icon={Layers} label="Events" value={detail.trace.event_count} />
                        <SummaryPill icon={Wrench} label="Tools" value={detail.trace.tool_calls} tone="cyan" />
                        <SummaryPill icon={Ban} label="Blocked" value={detail.trace.blocked_calls} tone={detail.trace.blocked_calls > 0 ? "red" : "slate"} />
                        <SummaryPill icon={Clock3} label="Duration" value={formatDuration(detail.trace.duration_ms)} />
                      </div>
                    </div>
                    {detail.events.length === 0 ? (
                      <EmptyState icon={Workflow} title="No events in this trace" className="m-4 h-[420px]" />
                    ) : (
                      <ExecutionGraph
                        key={`${label}-${detail.trace.trace_id}`}
                        events={detail.events}
                        edges={detail.edges}
                        expandedIds={expandedIds}
                        onToggle={toggleExpanded}
                        onSelect={handleNodeSelect}
                        heightClass="h-[500px]"
                      />
                    )}
                    <div className="border-t border-border bg-[#080d14]/70 p-2">
                      <div className="mb-1.5 flex items-center gap-1.5 px-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        <ListTree className="size-3" />
                        Timeline · {label}
                      </div>
                      <div className="scrollbar-thin max-h-[190px] overflow-y-auto">
                        <EventTimeline
                          events={detail.events}
                          startTime={detail.trace.started_at}
                          selectedId={selectedEvent?.span_id}
                          onSelect={(event) => setSelectedEvent(event)}
                          dense
                        />
                      </div>
                    </div>
                  </Card>
                ))}
              </div>
            </>
          ) : graphData.kind === "compare" && !detailB ? (
            <Notice tone="warning" title="Comparison data is incomplete">
              The backend returned comparison data without trace B. Select another comparison trace.
            </Notice>
          ) : null}
        </div>
      )}

      <EventDetailSheet event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
}
